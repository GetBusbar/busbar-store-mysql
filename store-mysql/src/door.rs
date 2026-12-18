// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the MySQL store on the typed store trait (`busbar_plugin_sdk::typed::store::Store`, IF §8.1). Every
//! method copies its request view to owned values, takes one host connection (the `Open` need), runs the [`engine`]
//! on it and gives the connection back to the host's pool. `open` is the store's migration (§7.2, round 31): it
//! settles an older settings bag, then `opened` runs the data step (`crate::migrate`: a 1.5.5 database is converted
//! in place, an empty one created, a current one costs one marker read) before the instance answers.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::{
    migrate_admit, ClockRec, CommitReq, Committed, InfoRec, ReadReq, Rows, ScanReq, Store, Values,
    DUR_LOCAL,
};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, Ctx, Describe, Endpoints, Full, Plugin, Settled,
};

use crate::cold;
use crate::engine;
use crate::migrate::{self, Arm, Done, Gate};
use crate::opts::Opts;
use crate::schema::{self, Facts};
use crate::settings::{self, SETTINGS_SCHEMA};
use crate::wire::{Conn, Crypto, Kept};

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB), the same bound
/// the engine fills its answers to.
const OUT_MAX: u64 = engine::REPLY_BYTES as u64;

/// One instance: the URL's options, the kept sessions of its pooled connections, the dataset it opened.
pub struct MysqlStore {
    opts: Opts,
    kept: Kept,
    /// The dataset `opened` admitted.
    facts: Option<Facts>,
    /// The most request bytes one entry accepts (`input_budget`).
    budget: usize,
    /// The canonical bag `open` converted an older one to; `settled` states it back to core.
    canonical: Option<SecureVec>,
}

/// The settled URL bytes (UTF-8 by construction: they were a JSON string) read as options; no refusal
/// quotes the URL.
fn opts_of(url: &[u8]) -> Result<Opts, Fail> {
    let text = std::str::from_utf8(url)
        .map_err(|_| Fail::refused_because(refused::R_CONFIG, crate::opts::WITHHELD))?;
    Opts::parse(text).map_err(|e| Fail::refused_because(refused::R_CONFIG, e.0))
}

impl MysqlStore {
    /// One connection for one entry.
    async fn connect(&self, cx: Ctx<'static>) -> Result<Conn, Fail> {
        Conn::open(cx, &self.opts, &self.kept)
            .await
            .map_err(crate::wire::Error::into_fail)
    }

    fn facts(&self) -> Result<&Facts, Fail> {
        self.facts.as_ref().ok_or_else(|| {
            Fail::failed_because(
                busbar_plugin_sdk::fail::failed::F_INTERNAL,
                "the mysql store is not open",
            )
        })
    }
}

impl Plugin for MysqlStore {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, config: &[u8]) -> Result<Self, Fail> {
        let settled = settings::settle(config)?;
        settings::budget_floor(settled.budget)?;
        for line in &settled.report {
            cx.services().log(level::WARN, line);
        }
        let opts = opts_of(&settled.url)?;
        Ok(MysqlStore {
            opts,
            kept: Kept::new(),
            facts: None,
            budget: settled.budget,
            canonical: settled.canonical,
        })
    }

    async fn opened(self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let mut conn = self.connect(cx).await?;
        let facts = start(&mut conn, cx).await;
        if facts.is_ok() {
            conn.release(&self.kept).await;
        } else {
            // A failed open keeps no idle session on the database: a peer node's migration would count it as a
            // live 1.5.5 writer.
            conn.discard().await;
        }
        Ok(MysqlStore {
            facts: Some(facts?),
            ..self
        })
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => out.config(bag),
            None => Ok(()),
        }
    }

    fn check(_cx: Ctx<'static>, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = settings::settle(config)?;
        // k1: the same floor `open` runs, so `--validate` refuses the budget `open` refuses.
        settings::budget_floor(settled.budget)?;
        let opts = opts_of(&settled.url)?;
        // The one endpoint this config will OPEN, exactly as the OPEN states it.
        let tls = tls_of(&opts);
        ends.open(&opts.dial, tls, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // The URL carries the login: the operator may write it as a secret reference (core hands `open` the
        // resolved text). No fact bits: a network store is neither ephemeral nor blocking.
        // `ATOMIC_COMMIT` (M17): `engine::commit` runs the candidate as one InnoDB transaction (every table is
        // InnoDB): the namespace locks, the slot row, the fences, the guard and every predicate are read before the
        // first mutation, and the mutations, the generations and the slot row are written in that transaction and made
        // durable by its one COMMIT. An error, a dropped transaction or a lost connection rolls it back. The native
        // crash case (`a_commit_cut_after_any_native_write_is_all_or_nothing`, src/tests/rc1_cluster.rs) cuts a real
        // commit after each of its native writes.
        d.ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .max_out(OUT_MAX);
    }
}

/// The open's work on its one connection, with the host's crypto, its `migrate_admit` gate and its log.
async fn start(conn: &mut Conn, cx: Ctx<'static>) -> Result<Facts, Fail> {
    let gate = |n: u64, after_rename: bool| {
        migrate_admit(cx, n).map_err(|_| cold::not_admitted(n, after_rename))
    };
    open_store(conn, &cx, &gate, &|done: &Done| cold::report(cx, done)).await
}

/// THE OPEN SEQUENCE on one connection: the server posture (a server that is not durable is refused before
/// anything is read or written), the data step (gated by `gate`; `report` hears of every arm but the current
/// one), then the native tables and the marker as the step left them.
pub(crate) async fn open_store(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    gate: Gate<'_>,
    report: &(dyn Fn(&Done) + Sync),
) -> Result<Facts, Fail> {
    schema::posture(conn)
        .await
        .map_err(crate::wire::Error::into_fail)?;
    let done = migrate::data(conn, crypto, gate)
        .await
        .map_err(migrate::fail_of)?;
    if done.arm != Arm::Current {
        report(&done);
    }
    schema::inspect_current(conn)
        .await
        .map_err(crate::wire::Error::into_fail)
}

/// The TLS mode the OPEN states: in band (the SSL-request packet, then the host's verified upgrade) for no `ssl-mode`
/// and for REQUIRED, VERIFY_CA and VERIFY_IDENTITY; none for DISABLED and for a `socket=` (`unix:` dest). Core judges
/// each; the store keeps no loopback, unix or plaintext rule.
pub(crate) fn tls_of(opts: &Opts) -> u32 {
    if opts.tls {
        need_flag::TLS_INBAND
    } else {
        need_flag::TLS_NONE
    }
}

impl Store for MysqlStore {
    const ATOMIC_COMMIT: bool = true;

    /// `input_budget`: an over-budget request is refused before it is decoded, and a candidate before the host
    /// hashes it.
    fn admit(&self, size: usize) -> Result<(), Fail> {
        engine::admit(size, self.budget)
    }

    fn info(&self) -> InfoRec {
        match &self.facts {
            Some(facts) => facts.info_rec(),
            None => InfoRec {
                dataset: [0; 16],
                atomic_domain: [0; 16],
                clock_authority: [0; 16],
                physical_version: 0,
                durability: DUR_LOCAL,
            },
        }
    }

    async fn read(&self, cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
        let request = q.with(engine::ReadReq::of)?;
        let facts = self.facts()?;
        let mut conn = self.connect(cx).await?;
        let done = engine::read(&mut conn, &cx, facts, &request, out).await;
        conn.release(&self.kept).await;
        done
    }

    async fn scan(&self, cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
        let request = q.with(engine::ScanReq::of)?;
        let facts = self.facts()?;
        let mut conn = self.connect(cx).await?;
        let done = engine::scan(&mut conn, &cx, facts, &request, out).await;
        conn.release(&self.kept).await;
        done
    }

    async fn commit(&self, cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
        // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is the
        // same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
        let fp = c.fingerprint()?;
        let request = c.with(|commit| engine::CommitReq::of(commit, fp))?;
        let facts = self.facts()?;
        let mut conn = self.connect(cx).await?;
        let done = engine::commit(&mut conn, &cx, facts, &request).await;
        conn.release(&self.kept).await;
        done
    }

    async fn clock(&self, cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        let facts = self.facts()?;
        let mut conn = self.connect(cx).await?;
        let done = engine::clock(&mut conn, facts, dataset).await;
        conn.release(&self.kept).await;
        done
    }
}

busbar_plugin_sdk::typed_plugin!(
    Store,
    MysqlStore,
    former_names: "mysql,busbar-store-mysql-plugin"
);
