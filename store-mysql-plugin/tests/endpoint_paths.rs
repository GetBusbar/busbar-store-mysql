// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 17: the store's describe states its operator-written fetch position. `check` declares
//! every endpoint the url names as operator infrastructure (private reach), and core lets such an endpoint name
//! its host only when the operator wrote it at a D_ENDPOINT_PATH `fetch` position; without one every private
//! endpoint is refused at check.

use busbar_plugin_abi::records::{endpoint_purpose, tag};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::FakeNeeds;
use busbar_store_mysql_plugin::PLUGIN;

#[test]
fn describe_declares_the_url_as_its_one_fetch_position() {
    let host = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let described = host
        .registry()
        .described(host.identity())
        .expect("image description");
    let declared: Vec<(u32, &str)> = described
        .items
        .iter()
        .filter(|(kind, _)| *kind == tag::D_ENDPOINT_PATH)
        .map(|(_, body)| {
            let (rec, pointer) = body.split_at(8);
            let purpose = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            (
                purpose,
                core::str::from_utf8(pointer).expect("a UTF-8 pointer"),
            )
        })
        .collect();
    assert_eq!(
        declared,
        [(endpoint_purpose::FETCH, "/url")],
        "describe states FETCH at /url, the position check's endpoints come from"
    );
}
