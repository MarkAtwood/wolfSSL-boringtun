// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Simple implementation of the client-side of the WireGuard protocol.
//!
//! <code>git clone https://github.com/cloudflare/boringtun.git</code>

#[cfg(feature = "device")]
pub mod device;

#[cfg(feature = "ffi-bindings")]
pub mod ffi;
#[cfg(feature = "jni-bindings")]
pub mod jni;
pub mod noise;

#[cfg(not(feature = "mock-instant"))]
pub(crate) mod sleepyinstant;

pub(crate) mod serialization;

/// Key generation for the DEPLOYED key exchange, P-256.
///
/// This module was called `x25519` and computed P-256, which was merely
/// confusing while that was the only curve in the tree. It is now actively
/// dangerous, because [`crate::noise::dh::X25519`] exists and is a different
/// thing, so the module says what it computes.
///
/// It delegates to the suite machinery rather than carrying its own copy of
/// the calls. Prefer going through a suite's own key exchange; this exists for
/// callers that are configuring a P-256 device and have no suite in hand yet.
pub mod p256 {
    use crate::noise::dh;
    use crate::noise::publickey::PublicKey;

    /// A fresh P-256 private key.
    pub fn dh_generate() -> [u8; dh::PRIVATE_KEY_LEN] {
        (dh::P256.generate)().expect("p-256 key generation")
    }

    /// The P-256 public key for a private key.
    pub fn dh_make_pub(private: &[u8]) -> PublicKey {
        (dh::P256.public)(private).expect("p-256 public key derivation")
    }
}
