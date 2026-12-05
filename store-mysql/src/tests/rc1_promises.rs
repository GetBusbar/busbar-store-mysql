// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rc1 promise suite's `caching_sha2_password` full-authentication promises (busbar 1.6.0 CHANGELOG, owner ruling S5):
//!
//! - PROM-4de5ddc6fa5270a3: over TCP busbar sends the password only to an RSA key the operator pinned
//!   (`server_public_key_sha256=<SHA-256 of the key's DER, 64 hex digits>`); without a pin the open is refused with a
//!   sentence that says so; over a unix socket (`socket=`) nothing changes, and neither does fast authentication of a
//!   cached account.
//! - PROM-0d66b0a3e1d4e68a: the store requires the operator's pinned RSA key for that exchange.
//!
//! Each case drives the store's own authentication loop (`Conn::continue_auth`) against an in-process server that
//! answers the handshake response with a scripted byte stream, and checks every byte the store sent back.

use super::*;
use sha2::Digest as _;
use std::io::{Read, Write};
use std::time::Duration;

/// The handshake's 20-byte scramble the server sent (the password is XORed with it before the RSA step).
const NONCE: [u8; 20] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x01,
    0x12, 0x23, 0x34, 0x45,
];

/// The operator's server key (its DER SubjectPublicKeyInfo bytes; the RSA step itself is the host's, stubbed below).
const OPERATOR_KEY_DER: &[u8] = b"0\x82\x01\"rc1-operator-pinned-server-public-key-der";

/// Another key: what a server (or anyone on the unencrypted path) supplies instead of the pinned one.
const OTHER_KEY_DER: &[u8] = b"0\x82\x01\"rc1-some-other-server-public-key-der";

/// The test account's password, as the URL spells it.
const PASSWORD: &[u8] = b"rc1-Zq9-pw";

/// The host's crypto for these cases: real SHA-256 (the pin is the SHA-256 of the key's DER, exactly what
/// `openssl pkey -pubin -outform der | openssl dgst -sha256` prints) and an RSA step that records the key and the
/// plaintext it was asked to encrypt.
#[derive(Default)]
struct Recording {
    encrypted: std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl Recording {
    fn encrypted(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.encrypted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Crypto for Recording {
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec> {
        match hash {
            Hash::Sha256 => Ok(SecureVec::from(sha2::Sha256::digest(data).to_vec())),
            _ => Err(Error::Crypto(CryptoErr::Unavailable)),
        }
    }
    fn rsa_oaep_sha1(&self, spki_der: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        self.encrypted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((spki_der.to_vec(), plain.to_vec()));
        Ok(b"rsa-ciphertext".to_vec())
    }
    fn random(&self, buf: &mut [u8]) -> Result<()> {
        buf.fill(7);
        Ok(())
    }
}

/// The 64 lowercase hex digits of the SHA-256 of `der`: the URL's `server_public_key_sha256` value.
fn pin_of(der: &[u8]) -> String {
    sha2::Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A `PUBLIC KEY` PEM block around `der`, as the server answers the key request.
fn pem_of(der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n").into_bytes()
}

/// One MySQL packet: the 3-byte little-endian length, the sequence id, the payload.
fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len())
        .expect("a small packet")
        .to_le_bytes();
    let mut out = vec![len[0], len[1], len[2], seq];
    out.extend_from_slice(payload);
    out
}

/// An OK packet (affected 0, insert id 0, status SERVER_STATUS_AUTOCOMMIT, no warnings).
const OK: [u8; 7] = [0x00, 0, 0, 0x02, 0x00, 0, 0];

/// The password and its NUL XORed with the scramble: the plaintext the RSA step must encrypt.
fn masked_password() -> Vec<u8> {
    let mut plain = PASSWORD.to_vec();
    plain.push(0);
    plain
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ NONCE[i % NONCE.len()])
        .collect()
}

/// What one exchange produced: the store's answer, the bytes the server received, and the RSA steps asked for.
struct Exchange {
    answer: Result<()>,
    received: Vec<u8>,
    encrypted: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Run the store's authentication loop for `url` (a `caching_sha2_password` session whose handshake response was
/// sent) against a server that writes `script` and records everything the store sends until it hangs up.
fn exchange(url: &str, script: Vec<u8>) -> Exchange {
    let opts = Opts::parse(url).unwrap_or_else(|_| panic!("the test URL parses"));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let _ = socket.write_all(&script);
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut received = Vec::new();
        let _ = socket.read_to_end(&mut received);
        received
    });
    let crypto = Recording::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let answer = runtime.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
        conn.sess.plugin = Plug::Sha2;
        conn.sess.nonce = NONCE.to_vec();
        let answer = conn.continue_auth(&crypto, &opts).await;
        drop(conn);
        answer
    });
    Exchange {
        answer,
        received: server.join().unwrap(),
        encrypted: crypto.encrypted(),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// PROM-4de5ddc6fa5270a3 (refusal clause) and PROM-0d66b0a3e1d4e68a: over plaintext TCP with no
/// `server_public_key_sha256`, a full-authentication request is refused with a sentence that names the missing pin,
/// before the store asks for the server's key or sends anything: the server receives nothing at all.
#[test]
fn promise_mysql_full_auth_over_tcp__without_a_pin_the_open_is_refused_and_nothing_is_sent() {
    let ran = exchange(
        "mysql://u:rc1-Zq9-pw@127.0.0.1:3306/d?ssl-mode=DISABLED",
        packet(0, &[0x01, 0x04]),
    );
    let Err(Error::Config(text)) = ran.answer else {
        panic!("a full-authentication request without a pin must be refused as configuration");
    };
    assert!(
        text.contains("requires an operator `server_public_key_sha256` pin"),
        "the refusal says the pin is required: {text}"
    );
    let fail = Error::Config(text).into_fail();
    assert_eq!(
        fail.status().0,
        busbar_plugin_sdk::types::Status::REFUSED.0,
        "the open is refused (a configuration verdict), not failed"
    );
    assert!(
        fail.text().contains("server_public_key_sha256"),
        "the open's answer carries the sentence: {}",
        fail.text()
    );
    assert!(
        ran.received.is_empty(),
        "no key request and no password: {:?}",
        ran.received
    );
    assert!(ran.encrypted.is_empty(), "nothing was encrypted");
}

/// PROM-4de5ddc6fa5270a3 (pinned clause and migration) and PROM-0d66b0a3e1d4e68a: with the operator's pin in the URL
/// (`server_public_key_sha256=<64 hex digits of the key DER's SHA-256>`), the store asks for the server's key, checks
/// it against the pin, and sends the password only RSA-encrypted to exactly that key: the password XORed with the
/// scramble goes to the RSA step with the pinned key, and the wire carries only the key request and the ciphertext.
#[test]
fn promise_mysql_full_auth_over_tcp__the_password_goes_only_to_the_pinned_key() {
    let url = format!(
        "mysql://u:rc1-Zq9-pw@127.0.0.1:3306/d?ssl-mode=DISABLED&server_public_key_sha256={}",
        pin_of(OPERATOR_KEY_DER)
    );
    let mut key_answer = vec![0x01];
    key_answer.extend_from_slice(&pem_of(OPERATOR_KEY_DER));
    let mut script = packet(0, &[0x01, 0x04]);
    script.extend_from_slice(&packet(2, &key_answer));
    script.extend_from_slice(&packet(4, &OK));
    let ran = exchange(&url, script);
    assert!(
        ran.answer.is_ok(),
        "the pinned exchange authenticates: {:?}",
        ran.answer.err()
    );
    assert_eq!(
        ran.encrypted,
        [(OPERATOR_KEY_DER.to_vec(), masked_password())],
        "one RSA step, to the pinned key, of the scrambled password"
    );
    let mut expected = packet(1, &[0x02]);
    expected.extend_from_slice(&packet(3, b"rsa-ciphertext"));
    assert_eq!(
        ran.received, expected,
        "the key request, then only the ciphertext"
    );
    assert!(
        !contains(&ran.received, PASSWORD),
        "the password never crosses in clear"
    );
}

/// PROM-4de5ddc6fa5270a3 and PROM-0d66b0a3e1d4e68a: a server that supplies any key other than the pinned one (1.5.5
/// encrypted to whatever key arrived) gets no password: the open is refused with a sentence naming the pin mismatch,
/// no RSA step runs, and the server received only the key request.
#[test]
fn promise_mysql_full_auth_over_tcp__a_server_supplied_key_that_is_not_the_pin_gets_no_password() {
    let url = format!(
        "mysql://u:rc1-Zq9-pw@127.0.0.1:3306/d?ssl-mode=DISABLED&server_public_key_sha256={}",
        pin_of(OPERATOR_KEY_DER)
    );
    let mut key_answer = vec![0x01];
    key_answer.extend_from_slice(&pem_of(OTHER_KEY_DER));
    let mut script = packet(0, &[0x01, 0x04]);
    script.extend_from_slice(&packet(2, &key_answer));
    script.extend_from_slice(&packet(4, &OK));
    let ran = exchange(&url, script);
    let Err(Error::Config(text)) = ran.answer else {
        panic!("a key that does not match the pin must be refused as configuration");
    };
    assert!(
        text.contains("does not match the operator's `server_public_key_sha256` pin")
            && text.contains("the password was not sent"),
        "the refusal names the mismatch: {text}"
    );
    assert!(ran.encrypted.is_empty(), "nothing was encrypted");
    assert_eq!(
        ran.received,
        packet(1, &[0x02]),
        "only the key request reached the server"
    );
}

/// PROM-4de5ddc6fa5270a3 (unix socket clause): over `socket=` full authentication is unchanged: no pin is needed and
/// the password goes as is (libmysqlclient's rule), with no key request and no RSA step.
#[test]
fn promise_mysql_full_auth_over_a_unix_socket__nothing_changes() {
    let mut script = packet(0, &[0x01, 0x04]);
    script.extend_from_slice(&packet(2, &OK));
    let ran = exchange(
        "mysql://u:rc1-Zq9-pw@localhost/d?socket=/run/mysqld/mysqld.sock",
        script,
    );
    assert!(
        ran.answer.is_ok(),
        "full authentication over the socket needs no pin: {:?}",
        ran.answer.err()
    );
    let mut password = PASSWORD.to_vec();
    password.push(0);
    assert_eq!(
        ran.received,
        packet(1, &password),
        "the password and its NUL, nothing else"
    );
    assert!(ran.encrypted.is_empty(), "no RSA step over the socket");
}

/// PROM-4de5ddc6fa5270a3 (fast authentication clause): a cached account's fast authentication (`01 03`, then OK) over
/// plaintext TCP still opens without a pin, and the store sends nothing after its handshake response.
#[test]
fn promise_mysql_fast_auth_of_a_cached_account__nothing_changes() {
    let mut script = packet(0, &[0x01, 0x03]);
    script.extend_from_slice(&packet(1, &OK));
    let ran = exchange(
        "mysql://u:rc1-Zq9-pw@127.0.0.1:3306/d?ssl-mode=DISABLED",
        script,
    );
    assert!(
        ran.answer.is_ok(),
        "fast authentication needs no pin: {:?}",
        ran.answer.err()
    );
    assert!(
        ran.received.is_empty(),
        "nothing is sent: {:?}",
        ran.received
    );
    assert!(ran.encrypted.is_empty(), "no RSA step");
}
