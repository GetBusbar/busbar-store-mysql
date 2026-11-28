// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the MySQL store on the store kind (`busbar_plugin_sdk::Store`, IF §8.1). Every method decodes
//! its request to owned values, takes one host connection (`need::open`), runs the [`engine`] on it and gives the
//! connection back to the host's pool. `open` is the store's migration (§7.2, round 31): it settles an older
//! settings bag, then runs the data step (`crate::migrate`: a 1.5.5 database is converted in place, an empty one
//! created, a current one costs one marker read) before it answers INSTANCE.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::{level, Digest, Host, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::need::{egress, ChainBytes};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{endpoint_purpose, settled, Full, Out, Reply};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::store::HostExt as _;
use busbar_plugin_sdk::{store, Store};

use crate::engine::{self, CommitReq, ReadReq, ScanReq};
use crate::migrate::{self, Arm};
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
    facts: Facts,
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

/// The gate's text when core cannot seal the store's recoverable credentials.
fn not_admitted(n: u64) -> String {
    format!(
        "CONFIG: this store holds {n} recoverable credentials and core could not admit sealing them; nothing \
         was written"
    )
}

impl MysqlStore {
    /// One connection for one entry.
    async fn connect(&self, h: &'static Host) -> Result<Conn, Fail> {
        Conn::open(h, &self.opts, &self.kept)
            .await
            .map_err(crate::wire::Error::into_fail)
    }
}

impl Open for MysqlStore {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settled = config.with(settings::settle)?;
        settings::budget_floor(settled.budget)?;
        for line in &settled.report {
            h.log(level::WARN, line);
        }
        let opts = opts_of(&settled.url)?;
        let kept = Kept::new();
        let mut conn = Conn::open(h, &opts, &kept)
            .await
            .map_err(crate::wire::Error::into_fail)?;
        let facts = start(&mut conn, h).await;
        if facts.is_ok() {
            conn.release(&kept).await;
        } else {
            // A failed open keeps no idle session on the database: a peer node's migration would count it as a
            // live 1.5.5 writer.
            conn.discard().await;
        }
        Ok(MysqlStore {
            opts,
            kept,
            facts: facts?,
            budget: settled.budget,
            canonical: settled.canonical,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag),
            None => Ok(()),
        }
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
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
        // `FB_ATOMIC_COMMIT` (M17): `engine::commit` runs the candidate as one InnoDB transaction (every table is
        // InnoDB): the namespace locks, the slot row, the fences, the guard and every predicate are read before the
        // first mutation, and the mutations, the generations and the slot row are written in that transaction and made
        // durable by its one COMMIT. An error, a dropped transaction or a lost connection rolls it back. The native
        // crash case (`tests/crash.rs`) cuts a commit after each of its native writes.
        d.facts(store::FB_ATOMIC_COMMIT)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .max_out(OUT_MAX);
    }
}

/// The open's work on its one connection: the server posture, the data step (gated by the host's
/// `migrate_admit`), then the native tables and the marker as the step left them.
async fn start(conn: &mut Conn, h: &'static Host) -> Result<Facts, Fail> {
    schema::posture(conn)
        .await
        .map_err(crate::wire::Error::into_fail)?;
    let crypto: &dyn Crypto = h;
    let gate = |n: u64| h.migrate_admit(n).map_err(|_| not_admitted(n));
    let done = migrate::data(conn, crypto, &gate)
        .await
        .map_err(migrate::fail_of)?;
    if done.arm != Arm::Current {
        h.log(level::INFO, &done.report());
    }
    schema::inspect_current(conn)
        .await
        .map_err(crate::wire::Error::into_fail)
}

/// A commit candidate, budget first: an over-budget candidate is refused before `fingerprint` (the host's
/// SHA-256 of exactly what core sent) does any work on it.
fn commit_request(
    bytes: &[u8],
    budget: usize,
    fingerprint: impl FnOnce(&[u8]) -> Result<[u8; 32], Fail>,
) -> Result<CommitReq, Fail> {
    engine::admit(bytes, budget)?;
    let fp = fingerprint(bytes)?;
    CommitReq::decode(bytes, fp, budget)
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
    async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let request = req.with(|bytes| ReadReq::decode(bytes, self.budget))?;
        let mut reply = Reply::new();
        let mut conn = self.connect(h).await?;
        let done = engine::read(&mut conn, h, &self.facts, &request, &mut reply).await;
        conn.release(&self.kept).await;
        done.map(|()| reply)
    }

    async fn scan(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let request = req.with(|bytes| ScanReq::decode(bytes, self.budget))?;
        let mut reply = Reply::new();
        let mut conn = self.connect(h).await?;
        let done = engine::scan(&mut conn, h, &self.facts, &request, &mut reply).await;
        conn.release(&self.kept).await;
        done.map(|()| reply)
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is the
        // same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
        let request = cand.with(|bytes| {
            commit_request(bytes, self.budget, |bytes| {
                let mut digest = Digest::empty();
                HostExt::digest_into(h, busbar_plugin_sdk::host::Hash::Sha256, bytes, &mut digest)
                    .map_err(Fail::from)?;
                <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
                    Fail::failed_because(
                        busbar_plugin_sdk::fail::failed::F_INTERNAL,
                        "the host's SHA-256 is not 32 bytes",
                    )
                })
            })
        })?;
        let mut reply = Reply::new();
        let mut conn = self.connect(h).await?;
        let done = engine::commit(&mut conn, h, &self.facts, &request, &mut reply).await;
        conn.release(&self.kept).await;
        done.map(|()| reply)
    }

    async fn clock(&self, h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let dataset = dataset.with(|bytes| engine::decode_dataset(bytes, self.budget))?;
        let mut reply = Reply::new();
        let mut conn = self.connect(h).await?;
        let done = engine::clock(&mut conn, &self.facts, dataset, &mut reply).await;
        conn.release(&self.kept).await;
        done.map(|()| reply)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        use busbar_plugin_sdk::records::Writer as _;
        out.put_pod(store::tag::INFO, &self.facts.info_rec())?;
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(
    Store,
    MysqlStore,
    former_names: "mysql,busbar-store-mysql-plugin"
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The store-memory lesson: an over-budget candidate is refused before it is hashed.
    #[test]
    fn an_over_budget_commit_is_refused_before_it_is_fingerprinted() {
        let hashed = std::cell::Cell::new(false);
        let over = commit_request(&[0u8; 32], 31, |_| {
            hashed.set(true);
            Ok([0; 32])
        });
        assert_eq!(over.err().unwrap().code(), refused::R_INVALID);
        assert!(
            !hashed.get(),
            "the fingerprint ran on an over-budget candidate"
        );
        // Within the budget the fingerprint runs (whatever the decode then makes of these bytes).
        drop(commit_request(&[0u8; 32], 32, |_| {
            hashed.set(true);
            Ok([0; 32])
        }));
        assert!(hashed.get());
    }
}
