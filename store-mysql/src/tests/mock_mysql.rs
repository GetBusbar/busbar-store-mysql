// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SCRIPTED MYSQL SERVER'S BYTES for this crate's socket tests: packets, the greeting, the login and INIT_BATCH
//! answers, and text-protocol result sets, written to a real `TcpStream` the store's client is connected to.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::proto::CapabilityFlags;

/// An OK packet (affected 0, insert id 0, status SERVER_STATUS_AUTOCOMMIT, no warnings).
pub(crate) const OK: [u8; 7] = [0x00, 0, 0, 0x02, 0x00, 0, 0];

/// An EOF packet (no warnings, status SERVER_STATUS_AUTOCOMMIT).
const EOF: [u8; 5] = [0xfe, 0, 0, 0x02, 0];

/// One MySQL packet: the 3-byte little-endian length, the sequence id, the payload.
pub(crate) fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len())
        .expect("a small packet")
        .to_le_bytes();
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&[len[0], len[1], len[2], seq]);
    out.extend_from_slice(payload);
    out
}

/// One client packet: its sequence id and payload, or `None` once the client hangs up.
pub(crate) fn read_packet(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).ok()?;
    let len = usize::from(hdr[0]) | usize::from(hdr[1]) << 8 | usize::from(hdr[2]) << 16;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    Some((hdr[3], body))
}

/// A server greeting (Protocol::HandshakeV10 layout) of `protocol` offering `caps` and, with
/// `CLIENT_PLUGIN_AUTH`, the auth `plugin`.
pub(crate) fn greeting(protocol: u8, caps: CapabilityFlags, plugin: &[u8]) -> Vec<u8> {
    let bits = caps.bits();
    let lower = (bits as u16).to_le_bytes();
    let upper = ((bits >> 16) as u16).to_le_bytes();
    let mut out = Vec::new();
    out.push(protocol);
    out.extend_from_slice(b"8.0.36\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&[1u8; 8]);
    out.push(0);
    out.extend_from_slice(&lower);
    out.push(45);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&upper);
    out.push(if caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
        21
    } else {
        0
    });
    out.extend_from_slice(&[0u8; 10]);
    if caps.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
        out.extend_from_slice(&[2u8; 12]);
        out.push(0);
    }
    if caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
        out.extend_from_slice(plugin);
        out.push(0);
    }
    out
}

/// Greet a client (protocol 10, `mysql_native_password`), admit its login, and answer its INIT_BATCH.
pub(crate) fn handshake(sock: &mut TcpStream) {
    let caps = CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH;
    sock.write_all(&packet(0, &greeting(10, caps, b"mysql_native_password")))
        .unwrap();
    read_packet(sock).expect("the handshake response");
    sock.write_all(&packet(2, &OK)).unwrap();
    read_packet(sock).expect("INIT_BATCH");
    sock.write_all(&packet(1, &OK)).unwrap();
}

/// Accept one client and run [`handshake`] with it.
pub(crate) fn accept(listener: &TcpListener) -> TcpStream {
    let (mut sock, _) = listener.accept().unwrap();
    handshake(&mut sock);
    sock
}

/// A Protocol::ColumnDefinition41 packet of type `ty` with `flags` (the binary charset).
fn column(ty: u8, flags: u16) -> Vec<u8> {
    let [lo, hi] = flags.to_le_bytes();
    vec![
        3, b'd', b'e', b'f', 0, 0, 0, 0, 0, 0x0c, 63, 0, 0, 0, 0, 0, ty, lo, hi, 0, 0, 0,
    ]
}

/// One text-protocol row: each field length-encoded, `None` as SQL NULL.
pub(crate) fn text_row(fields: &[Option<&[u8]>]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        let Some(bytes) = field else {
            out.push(0xfb);
            continue;
        };
        let n = bytes.len();
        if n < 251 {
            out.push(u8::try_from(n).unwrap());
        } else if n < 1 << 16 {
            out.push(0xfc);
            out.extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
        } else {
            out.push(0xfd);
            out.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes()[..3]);
        }
        out.extend_from_slice(bytes);
    }
    out
}

/// Write one text-protocol result set from sequence id 1: the column count, each `(type, flags)` column, EOF,
/// each row, EOF. Rows are written as they come, so a large reply is never held whole.
pub(crate) fn write_result<W, I>(out: &mut W, columns: &[(u8, u16)], rows: I) -> std::io::Result<()>
where
    W: Write,
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let mut seq = 0u8;
    let mut send = |out: &mut W, payload: &[u8]| {
        seq = seq.wrapping_add(1);
        out.write_all(&packet(seq, payload))
    };
    send(out, &[u8::try_from(columns.len()).unwrap()])?;
    for &(ty, flags) in columns {
        send(out, &column(ty, flags))?;
    }
    send(out, &EOF)?;
    for row in rows {
        send(out, row.as_ref())?;
    }
    send(out, &EOF)
}
