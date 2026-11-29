// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden::store`, which this repository does
//! not link): drives this store's linked image through its real entries, the crossings core makes, over a
//! deterministic host, and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`.
//! Equal transcripts are identical wire bytes.

#![allow(dead_code)]

use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::types::{Call, Status};

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// One crossing, recorded as a line. Returns its answer bytes.
fn cross(log: &mut String, label: &str, f: impl FnOnce(&mut OutLease) -> Status) -> Vec<u8> {
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let status = f(&mut lease);
    let bytes = lease.with_answer(<[u8]>::to_vec);
    let _ = write!(log, "{label} {} ", status.0);
    for b in &bytes {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}
/// A deterministic host: a fixed clock, a counter for randomness (reset per transcript), a stable mix for every
/// digest and MAC. A store transcript then depends only on the image and the requests.
pub mod det {
    use std::cell::Cell;

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    /// The clock every crossing reads: 2026-01-01T00:00:00Z, in nanoseconds.
    pub const NOW_NS: u64 = 1_767_225_600_000_000_000;

    std::thread_local! {
        static DRAWS: Cell<u64> = const { Cell::new(0) };
    }

    /// Restart the random counter (each transcript starts at the same draw).
    pub fn reset() {
        DRAWS.set(0);
    }

    fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
        for (lane, chunk) in out.chunks_mut(8).enumerate() {
            let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
            for byte in alg
                .to_le_bytes()
                .iter()
                .chain(key)
                .chain(&[0xff])
                .chain(data)
            {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
        }
    }

    fn out_len(number: u32) -> usize {
        match number {
            alg::SHA1 | alg::HMAC_SHA1 => 20,
            alg::SHA384 | alg::HMAC_SHA384 => 48,
            alg::SHA512 | alg::HMAC_SHA512 => 64,
            _ => 32,
        }
    }

    /// The `n`th 16-byte draw of a transcript (1 is the first), as `random` answers it.
    pub fn draw(n: u64) -> [u8; 16] {
        let mut out = [0; 16];
        mix(0, &n.to_le_bytes(), b"random", &mut out);
        out
    }

    pub struct Det;

    impl HostCrypto for Det {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            CryptoOut::written(out_len(r.alg), |out| {
                mix(r.alg, r.key, r.data, out);
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            let draw = DRAWS.get() + 1;
            DRAWS.set(draw);
            mix(0, &draw.to_le_bytes(), b"random", out);
            Ok(())
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            let mut out = [0; 32];
            mix(alg::HMAC_SHA256, key, &parts.concat(), &mut out);
            Ok(out)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    extern "C" fn now(_: Ctx<'_>) -> u64 {
        NOW_NS
    }

    const BASE: Host = host::<Det>();

    /// The host table: `host::<Det>()` with the fixed clock.
    pub static HOST: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(now),
            random: BASE.fns().random,
            crypto: BASE.fns().crypto,
            log: BASE.fns().log,
            log_level: BASE.fns().log_level,
            grow: BASE.fns().grow,
            deployment: BASE.fns().deployment,
            service: BASE.fns().service,
        },
    );
}

/// One store request, as core encodes it (the method's request bytes).
#[derive(Clone, Copy)]
pub enum StoreOp<'a> {
    Read(&'a [u8]),
    Scan(&'a [u8]),
    Commit(&'a [u8]),
    Clock(&'a [u8]),
}

/// A store image's transcript over the deterministic host ([`det`]): describe; check, then open, with `settings`
/// (answering each NEED step of the open with `answer`); info; then each of `ops` with every NEED step. The open's
/// NEED steps are recorded as `open.<n>`.
pub fn store(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    ops: &[StoreOp<'_>],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::store as kind;
    det::reset();
    let host: &'static Host = &det::HOST;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(host, lease));
    cross(&mut log, "check", |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), OPEN_DRY_RUN, lease) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(_) => Status::FAULT,
        }
    });
    let mut inst = None;
    let mut chain = None;
    let mut need = cross(&mut log, "open", |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), 0, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=64 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(&need);
        let mut done = false;
        need = cross(&mut log, &format!("open.{step}"), |lease| {
            match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, opened) => {
                    done = true;
                    inst = opened;
                    status
                }
            }
        });
        if done {
            chain = None;
        }
    }
    let Some(inst) = inst else { return log };
    cross(&mut log, "info", |lease| {
        kind::pack::info(0, |call| inst.call(kind::slot::info, call, lease))
    });
    for (n, op) in ops.iter().enumerate() {
        let (label, slot, bytes) = match *op {
            StoreOp::Read(b) => ("read", kind::slot::read, b),
            StoreOp::Scan(b) => ("scan", kind::slot::scan, b),
            StoreOp::Commit(b) => ("commit", kind::slot::commit, b),
            StoreOp::Clock(b) => ("clock", kind::slot::clock, b),
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(bytes.to_vec());
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| match *op {
                StoreOp::Read(_) => kind::pack::read(0, b.get(at), |c| f(c)),
                StoreOp::Scan(_) => kind::pack::scan(0, b.get(at), |c| f(c)),
                StoreOp::Commit(_) => kind::pack::commit(0, b.get(at), |c| f(c)),
                StoreOp::Clock(_) => kind::pack::clock(0, b.get(at), |c| f(c)),
            };
            match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=64 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(&mut log, &format!("{label}.{n}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
    }
    log
}
