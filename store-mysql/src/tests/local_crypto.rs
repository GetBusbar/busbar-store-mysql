// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST'S CRYPTO IN THIS CRATE'S LIVE TESTS: the store's connection logic takes its digests and its RSA step
//! from the host (`crate::wire::Crypto`); the live tests, which drive the client over a plain TCP stream to a
//! real server with no host, supply them here. SHA-256 is the `sha2` crate; SHA-1 (the `mysql_native_password`
//! scramble) is written out below and checked against its published vector. There is no RSA: a server that asks
//! for `caching_sha2_password` full authentication over this plaintext stream is answered `Unavailable`, so the
//! CI service's test user is a `mysql_native_password` user (or one whose sha2 password the server has cached).

use busbar_plugin_sdk::host::{CryptoErr, Hash};
use busbar_plugin_sdk::secure::SecureVec;
use sha2::Digest as _;

use crate::wire::{Crypto, Error, Result};

pub(crate) struct LocalCrypto;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Crypto for LocalCrypto {
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec> {
        match hash {
            Hash::Sha1 => Ok(SecureVec::from(sha1(data).to_vec())),
            Hash::Sha256 => Ok(SecureVec::from(sha2::Sha256::digest(data).to_vec())),
            _ => Err(Error::Crypto(CryptoErr::Unavailable)),
        }
    }

    fn rsa_oaep_sha1(&self, _spki_der: &[u8], _plain: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Crypto(CryptoErr::Unavailable))
    }

    fn random(&self, buf: &mut [u8]) -> Result<()> {
        use std::io::Read as _;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(buf))
            .map_err(|_| Error::Crypto(CryptoErr::Rng))
    }
}

#[test]
fn sha1_matches_its_published_vectors() {
    let hex = |d: [u8; 20]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        hex(sha1(&[b'a'; 1000])),
        "291e9a6c66994949b57ba5e650361e98fc36b1ba"
    );
}
