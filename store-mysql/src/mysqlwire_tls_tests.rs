// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TRANSPORT-SECURITY-POLICY §5 (store-mysql row): `ssl-mode`, TLS in band (the SSLRequest, then
//! the host's verified upgrade) and no plaintext fallback, against a scripted server.

use super::tests::packet;
use super::{Conn, Io, Opts};
use mysql_common::constants::CapabilityFlags;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

const CLIENT_SSL: u32 = 0x0000_0800;

/// Drive `f` to completion: the TCP transport blocks, so one poll finishes it.
fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the TCP transport must not pend"),
    }
}

/// A MySQL 8 greeting (protocol 10, `mysql_native_password`), offering TLS when `tls`.
fn greeting(tls: bool) -> Vec<u8> {
    let mut caps = (CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_LONG_PASSWORD
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB)
        .bits();
    if tls {
        caps |= CLIENT_SSL;
    }
    let mut payload = b"\x0a8.0.36\0\x01\0\0\0".to_vec();
    payload.extend_from_slice(&[7; 8]);
    payload.push(0);
    payload.extend_from_slice(&(caps as u16).to_le_bytes());
    payload.extend_from_slice(&[45, 2, 0]);
    payload.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    payload.push(21);
    payload.extend_from_slice(&[0; 10]);
    payload.extend_from_slice(&[7; 12]);
    payload.push(0);
    payload.extend_from_slice(b"mysql_native_password");
    payload.push(0);
    packet(0, &payload)
}

/// Greet a client whose options are `url`, then read its first packet: `(sequence id, payload)`,
/// or `None` when it sent nothing. Also the handshake's error text (empty when it succeeded).
fn first_reply(url: &str, tls: bool) -> (Option<(u8, Vec<u8>)>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut s = listener.accept().unwrap().0;
        s.write_all(&greeting(tls)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut head = [0_u8; 4];
        s.read_exact(&mut head).ok()?;
        let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
        let mut body = vec![0_u8; len];
        s.read_exact(&mut body).ok()?;
        Some((head[3], body))
    });
    let stream = TcpStream::connect(addr).unwrap();
    let opts = Opts::from_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
    let mut conn = Conn::new(Io::Tcp(stream), Arc::new(opts));
    let error = match run(conn.handshake(&[])) {
        Ok(()) => String::new(),
        Err(e) => e.to_string(),
    };
    drop(conn);
    (server.join().unwrap(), error)
}

fn capabilities(body: &[u8]) -> u32 {
    u32::from_le_bytes([body[0], body[1], body[2], body[3]])
}

/// Policy §5/§6 (owner D5): with no `ssl-mode` the store asks for TLS to every host, loopback
/// included, and a server that does not offer it (no CLIENT_SSL) fails the connect with the
/// policy's text: nothing, the login included, is sent in clear.
#[test]
fn no_ssl_mode_asks_for_tls_and_a_declining_server_gets_nothing_in_clear() {
    let (got, error) = first_reply("mysql://u:zq9pw@127.0.0.1:1/d", false);
    assert_eq!(got, None, "no handshake response in clear");
    assert!(
        error.contains(
            "BUSBAR-3142: the mysql server at 127.0.0.1:1 does not offer TLS, and busbar \
             connects only over verified TLS. Turn on TLS on the server, or set \
             ssl-mode=DISABLED and add this line to this instance's block: insecure_transport: \
             { accept: plaintext, reason: \"<why this is acceptable>\" }"
        ),
        "{error}"
    );
    assert!(!error.contains("zq9pw"), "{error}");
}

/// A server that offers TLS gets the SSLRequest first (32 bytes, sequence 1, CLIENT_SSL set,
/// 23 reserved zero bytes) for no `ssl-mode` and every verifying mode, in any letter case; the
/// login follows only over the upgraded connection (the scripted stream has no TLS, so it fails).
#[test]
fn a_server_offering_tls_gets_the_ssl_request_first() {
    for options in [
        "",
        "?ssl-mode=REQUIRED",
        "?ssl-mode=VERIFY_CA",
        "?ssl-mode=verify_identity",
        "?ssl_mode=Required",
    ] {
        let url = format!("mysql://u:zq9pw@127.0.0.1:1/d{options}");
        let (got, error) = first_reply(&url, true);
        let (seq, body) = got.unwrap_or_else(|| panic!("{url}: nothing sent"));
        assert_eq!(seq, 1, "{url}");
        assert_eq!(body.len(), 32, "{url}: an SSLRequest, not the login");
        assert_ne!(capabilities(&body) & CLIENT_SSL, 0, "{url}");
        assert!(body[9..].iter().all(|b| *b == 0), "{url}");
        assert!(!error.is_empty(), "{url}: no TLS on the scripted stream");
        assert!(!error.contains("zq9pw"), "{error}");
    }
}

/// `ssl-mode=DISABLED` is plaintext: the login goes out without CLIENT_SSL (busbar's host, not
/// the store, decides whether that connection may exist).
#[test]
fn ssl_mode_disabled_is_plaintext() {
    let (got, _) = first_reply("mysql://u:zq9pw@127.0.0.1:1/d?ssl-mode=DISABLED", true);
    let (seq, body) = got.expect("the login");
    assert_eq!(seq, 1);
    assert!(body.len() > 32, "a handshake response");
    assert_eq!(capabilities(&body) & CLIENT_SSL, 0);
}

/// `ssl-mode=PREFERRED` is refused as opportunistic with the policy's text, which quotes no
/// setting value (so no password).
#[test]
fn ssl_mode_preferred_is_refused_as_opportunistic() {
    for url in [
        "mysql://u@db.internal/d?ssl-mode=PREFERRED",
        "mysql://u:zq9pw@127.0.0.1/d?ssl-mode=preferred",
    ] {
        let e = Opts::from_url(url).expect_err(url).to_string();
        assert_eq!(
            e,
            "BUSBAR-3142: ssl-mode=PREFERRED is opportunistic: it falls back to plaintext \
             without telling anyone, which busbar never does. Set ssl-mode=REQUIRED (busbar \
             verifies the server against advanced.tls), or set ssl-mode=DISABLED and add this \
             line to this instance's block: insecure_transport: { accept: plaintext, reason: \
             \"<why this is acceptable>\" }",
            "{url}"
        );
    }
}

/// A unix socket carries no TLS: with no `ssl-mode` (or DISABLED) it is plaintext, and a
/// verifying mode on it is refused rather than silently ignored.
#[test]
fn a_unix_socket_carries_no_tls() {
    for url in [
        "mysql://u@localhost/d?socket=/run/mysqld/mysqld.sock",
        "mysql://u@localhost/d?socket=/run/mysqld/mysqld.sock&ssl-mode=DISABLED",
    ] {
        let o = Opts::from_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(o.target(), "unix:/run/mysqld/mysqld.sock");
    }
    let e =
        Opts::from_url("mysql://u@localhost/d?socket=/run/mysqld/mysqld.sock&ssl-mode=REQUIRED")
            .expect_err("TLS over a unix socket")
            .to_string();
    assert!(e.contains("TLS is not supported over a unix socket"), "{e}");
}
