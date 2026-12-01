// Copyright (c) 2026 wolfSSL Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The public key type, which carries its own length.
//!
//! Its own module because four layers need it, the noise core, the device, the
//! FFI and configuration parsing, and because putting it beside the handshake
//! made `suite` import from `handshake` while `handshake` imports `suite`.
//!
//! See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.

use crate::noise::errors::WireGuardError;

/// The longest public key any suite here uses: an uncompressed P-256 point.
///
/// Storage is sized by this and USED to the suite's length. A length handed to
/// a cryptographic call must come from the key, never from this.
pub const MAX_PUBLIC_KEY_LEN: usize = 65;

/// A public key of whatever length its suite uses.
///
/// Fixed storage plus a length rather than a `Vec`, because these are hash map
/// keys in the device and are copied on every handshake, so an allocation per
/// key would be felt. The same shape the Go tree settled on.
///
/// This replaces a bare `[u8; 65]`. That was sound while every suite a device
/// could serve was on its static key's curve, which the key-exchange-is-identity
/// boundary in DESIGN-2026-runtime-multisuite.md still says is true PER DEVICE.
/// What it is not is true per BUILD: an X25519 device's keys are 32 bytes and a
/// P-256 device's are 65, and the same binary serves either.
///
/// The padding past `n` is always zero, which is what lets `PartialEq` and
/// `Hash` be derived: two keys holding the same material must compare equal and
/// hash alike, and stale bytes past the length would break both.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct PublicKey {
    b: [u8; MAX_PUBLIC_KEY_LEN],
    n: usize,
}

impl PublicKey {
    /// Takes a public key of any length a suite may use.
    ///
    /// Returns an error rather than panicking, which is the point. This
    /// replaced an `assert_eq!` on the length, and the slice it is given comes
    /// from a parsed but UNAUTHENTICATED packet: once a suite with 32 byte keys
    /// existed, that assert was a remote panic reachable by anyone who could
    /// send a datagram.
    pub fn from_slice(src: &[u8]) -> Result<Self, WireGuardError> {
        if src.is_empty() || src.len() > MAX_PUBLIC_KEY_LEN {
            return Err(WireGuardError::WrongKey);
        }
        let mut b = [0u8; MAX_PUBLIC_KEY_LEN];
        b[..src.len()].copy_from_slice(src);
        Ok(PublicKey { b, n: src.len() })
    }

    /// The key material, without the storage padding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }

    /// Length in bytes, which is its suite's public key length.
    pub fn len(&self) -> usize {
        self.n
    }

    /// Whether this key holds no material at all.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// Deref to the bytes, so a key can be passed wherever the transcript needs a
/// slice without `.as_bytes()` at every call. Same reasoning as [`Digest`]:
/// this is a newtype over bytes with no other meaning, which is the case Deref
/// is for. It also means the length always travels with the material, so a
/// hashed or DH'd key is used to ITS length rather than to the storage's.
impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl std::ops::Deref for PublicKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The length must travel with the material, and the padding must not.
    #[test]
    fn a_key_carries_its_own_length() {
        let short = PublicKey::from_slice(&[7u8; 32]).unwrap();
        let long = PublicKey::from_slice(&[7u8; 65]).unwrap();

        assert_eq!(short.len(), 32);
        assert_eq!(long.len(), 65);
        assert_eq!(short.as_bytes().len(), 32, "the padding must not be visible");
        assert_ne!(short, long, "two lengths of the same byte are different keys");
    }

    /// Equality and hashing must see the material, not the storage.
    ///
    /// Device keys its peer table by this, so two keys holding the same
    /// material have to compare equal and hash alike. That is what the zeroed
    /// padding buys, and why PartialEq and Hash can be derived at all.
    #[test]
    fn equal_material_is_an_equal_key() {
        use std::collections::HashMap;

        let a = PublicKey::from_slice(&[3u8; 32]).unwrap();
        let b = PublicKey::from_slice(&[3u8; 32]).unwrap();
        assert_eq!(a, b);

        let mut m = HashMap::new();
        m.insert(a, "peer");
        assert_eq!(m.get(&b), Some(&"peer"), "an equal key did not find its entry");
    }

    /// A wrong length is an error, never a panic.
    ///
    /// This is the whole reason the type exists. The slice it is handed comes
    /// from a parsed but unauthenticated packet, and the assert_eq! this
    /// replaced was a remote panic reachable by anyone who could send a
    /// datagram once a suite with 32 byte keys existed.
    #[test]
    fn a_wrong_length_is_refused_rather_than_panicking() {
        assert!(PublicKey::from_slice(&[]).is_err(), "an empty key was accepted");
        assert!(
            PublicKey::from_slice(&[1u8; MAX_PUBLIC_KEY_LEN + 1]).is_err(),
            "a key longer than the storage was accepted"
        );
        for n in 1..=MAX_PUBLIC_KEY_LEN {
            assert!(PublicKey::from_slice(&vec![1u8; n]).is_ok(), "{n} bytes was refused");
        }
    }
}
