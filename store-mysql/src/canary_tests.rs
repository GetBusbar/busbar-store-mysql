// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 (DES-store-zeroizing-residual T4): the wipe proofs of this crate run under the sdk's allocation watch
//! (`busbar_plugin_sdk::ffi::test_watch`). Every block freed while it is armed is scanned for the canary, and the
//! canary is written only into guarded storage, so a block that still holds it when freed is an unwiped copy.

use busbar_plugin_sdk::ffi::test_watch::Watch;
use busbar_plugin_sdk::secure::SecureVec;

#[global_allocator]
static WATCH: Watch = Watch::new();

pub(crate) const CANARY: &[u8] = b"busbar-q24-canary-0123456789abcd";
pub(crate) const PAYLOAD_LEN: usize = 128;
const OFFSET: usize = 32;

/// A value in guarded storage with the canary inside it.
pub(crate) fn payload() -> SecureVec {
    let mut value = SecureVec::zeroed(PAYLOAD_LEN);
    value.fill(b'P');
    value[OFFSET..OFFSET + CANARY.len()].copy_from_slice(CANARY);
    value
}

/// How many blocks freed while `f` ran still held the canary.
pub(crate) fn unwiped(f: impl FnOnce()) -> usize {
    WATCH.armed(CANARY, f).blocks_containing_canary
}

/// The control: a copy that is not wiped is seen by the watch, so a zero from [`unwiped`] means wiped.
#[test]
fn the_watch_sees_an_unwiped_copy() {
    let leaked = unwiped(|| drop(std::hint::black_box(payload().as_slice().to_vec())));
    assert!(leaked > 0);
}
