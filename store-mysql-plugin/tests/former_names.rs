// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 2: a config that names this store by its 1.5.5 module name resolves
//! through the loader's matcher against the store's own door.

use busbar_plugin_loader::boot::{select, Candidate, Uses};
use serde_json::json;

const FORMER: &str = "busbar-store-mysql-plugin";

#[test]
fn a_config_naming_the_1_5_5_module_resolves_through_the_loader_matcher() {
    let former = busbar_store_mysql::MACRO_DOOR.former_names();
    assert!(
        former.contains(&FORMER),
        "the door declares its 1.5.5 name {FORMER}, got {former:?}"
    );
    let candidate = Candidate::linked(busbar_store_mysql::door)
        .expect("the store's door reads back")
        .answering(former);
    let uses = Uses::of(&json!({"store": {"module": FORMER}}));
    let chosen = select(&uses, std::slice::from_ref(&candidate));
    assert_eq!(chosen.len(), 1, "the 1.5.5 module name selects the store");
    assert_eq!(chosen[0].candidate, 0);
}
