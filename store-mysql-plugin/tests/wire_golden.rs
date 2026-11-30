// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, info) for each settings bag of the conformance cases and one valid bag was recorded
//! from the image before its port to the typed interface, and the image must answer exactly it. The open's NEEDs get
//! the answer core gives when the database cannot be reached ([`golden::unreachable`]), which is deterministic. A
//! changed byte fails here with the transcript.

mod golden;

const BAGS: &[&[u8]] = &[
    br#"{}"#,
    br#"{"input_budget":67108864}"#,
    br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":16777215}"#,
    br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":0}"#,
    br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":"big"}"#,
    br#"{"url":"mysql://u:p@db.internal/db?ssl-mode=PREFERRED","input_budget":67108864}"#,
    br#"{"url":"mysql://u:p@db/db?socket=/run/mysqld.sock&ssl-mode=REQUIRED","input_budget":67108864}"#,
    br#"{"url":"postgres://u:p@db/db","input_budget":67108864}"#,
    br#"{"url":"mysql://u:p@db.internal/db?ssl-mode=REQUIRED","input_budget":67108864}"#,
    br#"{"url":"mysql://u:p@127.0.0.1/db?ssl-mode=DISABLED","legacy":true}"#,
];

#[test]
fn the_wire_is_the_recorded_golden() {
    let mut wire = String::new();
    for bag in BAGS {
        wire += &golden::store(&busbar_store_mysql::PLUGIN, bag, golden::unreachable);
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
