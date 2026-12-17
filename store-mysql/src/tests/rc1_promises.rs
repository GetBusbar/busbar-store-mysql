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
use crate::mock_mysql::{packet, OK};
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
            Hash::Sha256 => Ok(SecureVec::from(crate::local_crypto::sha256(data).to_vec())),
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
    crate::local_crypto::sha256(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A `PUBLIC KEY` PEM block around `der`, as the server answers the key request.
fn pem_of(der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n").into_bytes()
}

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
fn promise_mysql_full_auth_over_tcp_without_a_pin_the_open_is_refused_and_nothing_is_sent() {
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
fn promise_mysql_full_auth_over_tcp_the_password_goes_only_to_the_pinned_key() {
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
fn promise_mysql_full_auth_over_tcp_a_server_supplied_key_that_is_not_the_pin_gets_no_password() {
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
fn promise_mysql_full_auth_over_a_unix_socket_nothing_changes() {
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
fn promise_mysql_fast_auth_of_a_cached_account_nothing_changes() {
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

#[test]
fn auth_switch_refuses_unexpected_scramble_lengths_and_clears_nonce_on_success() {
    let opts = Opts::parse("mysql://u:pw@127.0.0.1/d?ssl-mode=DISABLED").unwrap();
    let run_case = |switch_payload: Vec<u8>, reply_ok: bool| -> (Result<()>, bool, usize, usize) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.write_all(&packet(0, &switch_payload));
            if reply_ok {
                if crate::mock_mysql::read_packet(&mut socket).is_some() {
                    let _ = socket.write_all(&packet(2, &OK));
                }
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (res, broken, nonce_len, nonce_cap) = runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
            conn.sess.plugin = Plug::Sha2;
            conn.sess.nonce = vec![9u8; 20];
            let res = conn.continue_auth(&Recording::default(), &opts).await;
            (
                res,
                conn.broken,
                conn.sess.nonce.len(),
                conn.sess.nonce.capacity(),
            )
        });
        server.join().unwrap();
        (res, broken, nonce_len, nonce_cap)
    };

    // Too-long native scramble.
    let mut bad_native = vec![0xfe];
    bad_native.extend_from_slice(b"mysql_native_password\0");
    bad_native.extend_from_slice(&[3u8; 25]);
    bad_native.push(0);
    let (res, broken, ..) = run_case(bad_native, false);
    assert!(matches!(res, Err(Error::Protocol(_))));
    assert!(broken);

    // Too-short sha2 scramble.
    let mut bad_sha2 = vec![0xfe];
    bad_sha2.extend_from_slice(b"caching_sha2_password\0");
    bad_sha2.extend_from_slice(&[3u8; 10]);
    bad_sha2.push(0);
    let (res, broken, ..) = run_case(bad_sha2, false);
    assert!(matches!(res, Err(Error::Protocol(_))));
    assert!(broken);

    // Non-empty cleartext switch data.
    let mut bad_clear = vec![0xfe];
    bad_clear.extend_from_slice(b"mysql_clear_password\0");
    bad_clear.extend_from_slice(b"extra\0");
    let (res, broken, ..) = run_case(bad_clear, false);
    assert!(matches!(res, Err(Error::Protocol(_))));
    assert!(broken);

    // Successful auth clears the nonce buffer.
    let (res, broken, len, cap) = run_case(OK.to_vec(), true);
    assert!(res.is_ok());
    assert!(!broken);
    assert_eq!((len, cap), (0, 0));
}

#[test]
fn rejected_init_batch_is_remembered_across_connection_resets() {
    use crate::mock_mysql::{greeting, read_packet};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let caps = CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH;
    let greet = packet(0, &greeting(10, caps, b"mysql_native_password"));
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(&greet).unwrap();
        let _ = read_packet(&mut socket).unwrap();
        socket.write_all(&packet(2, &OK)).unwrap();
        // Initial handshake tries INIT_BATCH and gets ER_UNKNOWN_SYSTEM_VARIABLE (1193 = 0x04a9).
        let (_, batch) = read_packet(&mut socket).unwrap();
        assert_eq!(&batch[1..], INIT_BATCH.as_bytes());
        socket
            .write_all(&packet(1, b"\xff\xa9\x04#HY000unknown system variable"))
            .unwrap();
        for stmt in INIT {
            let (_, got) = read_packet(&mut socket).unwrap();
            assert_eq!(&got[1..], stmt.as_bytes());
            socket.write_all(&packet(1, &OK)).unwrap();
        }
        // On reset, client sends COM_RESET_CONNECTION and goes straight to INIT without INIT_BATCH.
        let (_, reset_pkt) = read_packet(&mut socket).unwrap();
        assert_eq!(reset_pkt, &[COM_RESET_CONNECTION]);
        socket.write_all(&packet(1, &OK)).unwrap();
        for stmt in INIT {
            let (_, got) = read_packet(&mut socket).unwrap();
            assert_eq!(&got[1..], stmt.as_bytes());
            socket.write_all(&packet(1, &OK)).unwrap();
        }
    });
    let opts = Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&Recording::default(), &opts, stream)
            .await
            .unwrap();
        assert!(conn.sess.init_batch_unsupported);
        conn.reset().await.unwrap();
    });
    server.join().unwrap();
}

#[test]
fn buffered_plaintext_bytes_before_tls_upgrade_are_refused_and_break_connection() {
    use crate::mock_mysql::greeting;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let caps = CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_SSL;
    let mut bytes = packet(0, &greeting(10, caps, b"mysql_native_password"));
    bytes.extend_from_slice(&packet(1, b"injected-plaintext"));
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(&bytes).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut sink = Vec::new();
        let _ = socket.read_to_end(&mut sink);
    });
    let opts = Opts::parse(&format!("mysql://u:p@127.0.0.1:{}/d", addr.port())).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
        let _ = conn.read_packet().await.unwrap();
        assert!(!conn.inbuf.is_empty());
        match conn.secure(&opts, caps).await {
            Err(Error::Protocol(text)) => {
                assert!(
                    text.contains("unencrypted data before the TLS upgrade"),
                    "{text}"
                );
            }
            other => panic!("expected unencrypted data protocol error, got {other:?}"),
        }
        assert!(conn.broken, "connection must be marked broken");
    });
    server.join().unwrap();
}

#[test]
fn streaming_more_than_max_result_rows_returns_limit_and_breaks_connection() {
    use crate::mock_mysql::handshake;
    use std::io::BufWriter;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
            handshake(&mut s);
            s
        };
        let _ = crate::mock_mysql::read_packet(&mut sock).unwrap();
        let mut writer = BufWriter::with_capacity(64 * 1024, sock);
        // Column count = 1, 1 column def, EOF.
        let mut seq = 1u8;
        let _ = writer.write_all(&packet(seq, &[1]));
        seq = seq.wrapping_add(1);
        let col = [
            3, b'd', b'e', b'f', 0, 0, 0, 0, 0, 0x0c, 63, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0,
        ];
        let _ = writer.write_all(&packet(seq, &col));
        seq = seq.wrapping_add(1);
        let _ = writer.write_all(&packet(seq, &[0xfe, 0, 0, 0x02, 0]));
        for _ in 0..=MAX_RESULT_ROWS {
            seq = seq.wrapping_add(1);
            if writer.write_all(&[1, 0, 0, seq, 0]).is_err() {
                break;
            }
        }
        let _ = writer.flush();
    });
    let opts = Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&Recording::default(), &opts, stream)
            .await
            .unwrap();
        let err = conn.query_drop("SELECT 1").await.unwrap_err();
        assert!(
            matches!(err, Error::Limit(_)),
            "expected Limit, got {err:?}"
        );
        assert!(conn.broken, "exceeding MAX_RESULT_ROWS breaks connection");
        let next = conn.query_drop("SELECT 1").await.unwrap_err();
        assert!(
            matches!(next, Error::Io("connection is broken")),
            "broken connection must refuse next command, got {next:?}"
        );
    });
    server.join().unwrap();
}
