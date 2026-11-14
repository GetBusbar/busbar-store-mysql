// SPDX-License-Identifier: Apache-2.0

//! Compressed MySQL packet codec bench (SMALL-DEP-WINS F.5).
//!
//! Drives the public `PacketCodec` the store's connection logic uses (`compress(level)`,
//! `encode`, `decode`) once `CLIENT_COMPRESS` is negotiated. Groups:
//! `roundtrip_{256B,16KiB,1MiB}` at `Compression::default()` and `Compression::fast()`, and
//! `decode_only_1MiB` (server result sets dominate the compressed traffic). 256 B covers the
//! small-packet regime just above `MIN_COMPRESS_LENGTH`. The payload is a fixed seed of
//! row-like text (repeated column values) and random runs. It lands before any flate2
//! backend change so the A/B (base = dev, head = the zlib-rs opt-in) has a base.

use bytes::BytesMut;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use mysql_common::proto::codec::{Compression, PacketCodec};
use std::hint::black_box;

const KIB: usize = 1024;

/// xorshift64*: a fixed-seed byte source, so every run and both arms see the same payload.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Row-like bytes: length-prefixed column text that repeats across rows, with random runs
/// (ids, timestamps, blobs) between them.
fn row_like(len: usize) -> Vec<u8> {
    const COLUMNS: [&[u8]; 5] = [
        b"busbar.usage.v1",
        b"tenant-0042/principal/service-account",
        b"2026-11-14T08:15:00.000000Z",
        b"{\"input\":1200,\"output\":340,\"cached\":0}",
        b"openai/gpt-4.1-mini",
    ];
    let mut rng = Seeded(0x5eed_0fab_1e5e_ed00);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let r = rng.next();
        if r.is_multiple_of(5) {
            let run = 4 + (r >> 8) as usize % 28;
            for _ in 0..run {
                out.push(rng.next() as u8);
            }
        } else {
            let column = COLUMNS[(r >> 16) as usize % COLUMNS.len()];
            out.push(column.len() as u8);
            out.extend_from_slice(column);
        }
    }
    out.truncate(len);
    out
}

fn compressed(level: Compression) -> PacketCodec {
    let mut codec = PacketCodec::default();
    codec.compress(level);
    codec
}

fn encode(codec: &mut PacketCodec, payload: &[u8], wire: &mut BytesMut) {
    codec.reset_seq_id();
    codec
        .encode(&mut &payload[..], wire)
        .expect("the bench packet encodes");
}

fn decode(codec: &mut PacketCodec, wire: &mut BytesMut, out: &mut Vec<u8>) {
    codec.reset_seq_id();
    while !codec.decode(wire, out).expect("the bench packet decodes") {
        assert!(!wire.is_empty(), "the bench packet is truncated");
    }
}

fn roundtrip(c: &mut Criterion) {
    let mut group = c.benchmark_group("roundtrip");
    for (label, len) in [("256B", 256), ("16KiB", 16 * KIB), ("1MiB", 1024 * KIB)] {
        let payload = row_like(len);
        group.throughput(Throughput::Bytes(len as u64));
        for (level_name, level) in [
            ("default", Compression::default()),
            ("fast", Compression::fast()),
        ] {
            let mut encoder = compressed(level);
            let mut decoder = compressed(level);
            let mut wire = BytesMut::with_capacity(len + 64);
            let mut out = Vec::with_capacity(len);
            group.bench_function(format!("roundtrip_{label}/{level_name}"), |b| {
                b.iter(|| {
                    wire.clear();
                    out.clear();
                    encode(&mut encoder, black_box(&payload), &mut wire);
                    decode(&mut decoder, &mut wire, &mut out);
                    black_box(out.len())
                })
            });
        }
    }
    group.finish();
}

fn decode_only(c: &mut Criterion) {
    let len = 1024 * KIB;
    let payload = row_like(len);
    let mut group = c.benchmark_group("decode_only");
    group.throughput(Throughput::Bytes(len as u64));
    for (level_name, level) in [
        ("default", Compression::default()),
        ("fast", Compression::fast()),
    ] {
        let mut wire = BytesMut::with_capacity(len + 64);
        encode(&mut compressed(level), &payload, &mut wire);
        let mut decoder = compressed(level);
        let mut out = Vec::with_capacity(len);
        group.bench_function(format!("decode_only_1MiB/{level_name}"), |b| {
            b.iter_batched_ref(
                || wire.clone(),
                |src| {
                    out.clear();
                    decode(&mut decoder, src, &mut out);
                    black_box(out.len())
                },
                BatchSize::LargeInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, roundtrip, decode_only);
criterion_main!(benches);
