// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire's secret buffers: codec targets (`Vec`, `BytesMut`) that wipe what they hold when
//! they grow (the old block, before it is freed) and when they drop. Free-path wipes live here,
//! beside the types, as core's own wiping buffers keep theirs beside `SecureVec`.

use busbar_contract::abi::sdk::wipe::wipe_bytes;
use bytes::BytesMut;
use zeroize::Zeroize;

/// A kept packet buffer (a codec target, so a plain `Vec`): its whole allocation is wiped when it
/// is recycled (`mysqlwire::wipe_kept`) and when it drops.
#[derive(Default)]
pub(crate) struct SecretBuf(pub(crate) Vec<u8>);
impl std::ops::Deref for SecretBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}
impl std::ops::DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}
impl Drop for SecretBuf {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

pub(crate) struct SecretBytes(pub(crate) BytesMut);

/// Room for `additional` more bytes; growth moves the live bytes into a fresh block and wipes the
/// old one before it is freed (never the codec's own reallocation).
pub(crate) fn reserve_wiping(buf: &mut BytesMut, additional: usize) {
    if additional > buf.capacity() - buf.len() {
        let required = buf
            .len()
            .checked_add(additional)
            .expect("buffer capacity overflow");
        // Geometric growth avoids quadratic copying on repeated small appends.
        let capacity = buf
            .capacity()
            .checked_mul(2)
            .unwrap_or(required)
            .max(required);
        let mut replacement = BytesMut::with_capacity(capacity);
        replacement.extend_from_slice(buf);
        buf.as_mut().zeroize();
        *buf = replacement;
    }
}
impl std::ops::Deref for SecretBytes {
    type Target = BytesMut;
    fn deref(&self) -> &BytesMut {
        &self.0
    }
}
impl std::ops::DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut BytesMut {
        &mut self.0
    }
}
impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

/// Wipe bytes a buffer keeps and will reuse (core's `secure::wipe`): not dead stores, the
/// allocation is written and read again; the final wipe before the free is the drop's.
pub(crate) fn wipe_reused(bytes: &mut [u8]) {
    bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
