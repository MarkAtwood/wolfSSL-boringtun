// Copyright (c) 2026 wolfSSL Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The key exchanges a suite can name.
//!
//! Its own module because this was the one primitive family `Suite` had no slot
//! for: the hash, both MACs and both AEADs were already function pointers on
//! the suite, while the key exchange was three hardcoded P-256 calls, one of
//! them in a module literally named `x25519` that computed P-256.
//!
//! The key exchange is still identity. A device has ONE static key pair and
//! every suite it serves is on that key's curve, which
//! DESIGN-2026-runtime-multisuite.md calls the one boundary of agility. What
//! this module buys is that the curve is a property of the SUITE rather than of
//! the build, so the same binary can be an X25519 device or a P-256 device.
//!
//! See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.

use wolfssl_wolfcrypt::curve25519::Curve25519Key;
use wolfssl_wolfcrypt::ecc::ECC;
use wolfssl_wolfcrypt::random::RNG;

use crate::noise::errors::WireGuardError;
use crate::noise::publickey::PublicKey;

/// Length of a private key, which is 32 for both curves served here.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of a shared secret, which is also 32 for both.
pub const SHARED_SECRET_LEN: usize = 32;

/// A suite's key exchange.
///
/// Function pointers rather than a trait object for the same reason the rest of
/// `Suite` uses them: a suite is a value chosen at runtime, from configuration
/// or from an inbound message, which a type parameter cannot express.
pub struct Dh {
    /// Wire length of a public key under this exchange.
    pub public_key_len: usize,
    /// Generates a private key, drawing from wolfCrypt's own DRBG.
    ///
    /// Deliberately takes no entropy source: a validated module must seed
    /// itself, so handing one in would be wrong rather than merely unused.
    pub generate: fn() -> Result<[u8; PRIVATE_KEY_LEN], WireGuardError>,
    /// Derives the public key for a private key.
    pub public: fn(&[u8]) -> Result<PublicKey, WireGuardError>,
    /// The shared secret from a private key and a peer's wire-encoded public
    /// key.
    pub shared: fn(&[u8], &[u8]) -> Result<[u8; SHARED_SECRET_LEN], WireGuardError>,
}

/// P-256, with public keys in X9.63 uncompressed form.
///
/// The deployed exchange. Every wolfGuard in the field uses it, and the 65 byte
/// public key is what makes a legacy initiation 246 bytes.
pub static P256: Dh = Dh {
    public_key_len: 65,
    generate: p256_generate,
    public: p256_public,
    shared: p256_shared,
};

/// X25519, stock WireGuard's exchange, with raw 32 byte little-endian keys.
pub static X25519: Dh = Dh {
    public_key_len: 32,
    generate: x25519_generate,
    public: x25519_public,
    shared: x25519_shared,
};

/// Turns a wolfCrypt error code into the one error this layer reports.
///
/// The code itself is dropped rather than carried. A caller cannot act on it,
/// and `WireGuardError` is what the whole noise layer speaks; the alternative
/// is a new error variant per curve with nothing reading them.
fn wc(_code: i32) -> WireGuardError {
    WireGuardError::WrongKey
}

fn rng() -> Result<RNG, WireGuardError> {
    RNG::new().map_err(wc)
}

fn p256_generate() -> Result<[u8; PRIVATE_KEY_LEN], WireGuardError> {
    let mut r = rng()?;
    let mut ecc = ECC::generate(PRIVATE_KEY_LEN as i32, &mut r, None, None).map_err(wc)?;
    let mut out = [0u8; PRIVATE_KEY_LEN];
    ecc.export_private(&mut out).map_err(wc)?;
    Ok(out)
}

fn p256_public(private: &[u8]) -> Result<PublicKey, WireGuardError> {
    if private.len() != PRIVATE_KEY_LEN {
        return Err(WireGuardError::WrongKey);
    }
    let mut ecc =
        ECC::import_private_key_ex(private, &[], ECC::SECP256R1, None, None).map_err(wc)?;
    let mut r = rng()?;
    ecc.make_pub(Some(&mut r)).map_err(wc)?;
    let mut point = [0u8; 65];
    let size = ecc.export_x963(&mut point).map_err(wc)?;
    if size != point.len() {
        return Err(WireGuardError::WrongKey);
    }
    PublicKey::from_slice(&point)
}

fn p256_shared(private: &[u8], peer: &[u8]) -> Result<[u8; SHARED_SECRET_LEN], WireGuardError> {
    if private.len() != PRIVATE_KEY_LEN {
        return Err(WireGuardError::WrongKey);
    }
    let r = rng()?;
    let mut mine =
        ECC::import_private_key_ex(private, &[], ECC::SECP256R1, None, None).map_err(wc)?;
    let mut theirs = ECC::import_x963_ex(peer, ECC::SECP256R1, None, None).map_err(wc)?;
    mine.set_rng(r).map_err(wc)?;
    let mut out = [0u8; SHARED_SECRET_LEN];
    let size = mine.shared_secret(&mut theirs, &mut out).map_err(wc)?;
    if size != out.len() {
        return Err(WireGuardError::WrongKey);
    }
    Ok(out)
}

/// Clamps a scalar per RFC 7748: low three bits clear, bit 255 clear, bit 254
/// set.
///
/// Not optional, and not a nicety. wolfCrypt REFUSES an unclamped scalar, as
/// curve25519_priv_clamp_check, before doing any arithmetic. Other
/// implementations clamp silently inside the multiplication and so accept any
/// 32 bytes, and stock WireGuard clamps the key it stores, so without this
/// wolfGuard would reject a private key every stock peer regards as valid.
/// Clamping is idempotent, so doing it per use is the same scalar as clamping
/// once at configuration.
fn clamped(private: &[u8]) -> [u8; PRIVATE_KEY_LEN] {
    let mut out = [0u8; PRIVATE_KEY_LEN];
    out.copy_from_slice(private);
    out[0] &= 248;
    out[31] = (out[31] & 127) | 64;
    out
}

fn x25519_generate() -> Result<[u8; PRIVATE_KEY_LEN], WireGuardError> {
    let r = rng()?;
    let mut out = [0u8; PRIVATE_KEY_LEN];
    Curve25519Key::generate_priv(&r, &mut out).map_err(wc)?;
    Ok(clamped(&out))
}

fn x25519_public(private: &[u8]) -> Result<PublicKey, WireGuardError> {
    if private.len() != PRIVATE_KEY_LEN {
        return Err(WireGuardError::WrongKey);
    }
    let mut point = [0u8; 32];
    Curve25519Key::make_pub(&clamped(private), &mut point).map_err(wc)?;
    PublicKey::from_slice(&point)
}

fn x25519_shared(private: &[u8], peer: &[u8]) -> Result<[u8; SHARED_SECRET_LEN], WireGuardError> {
    if private.len() != PRIVATE_KEY_LEN || peer.len() != 32 {
        return Err(WireGuardError::WrongKey);
    }
    /* LITTLE endian at all three steps, which is what the `false` means and
     * what WireGuard uses. The non-_ex forms are big endian: wolfSSL's
     * wc_curve25519_import_private and _import_public call their _ex variants
     * with EC25519_BIG_ENDIAN, and wc_curve25519_shared_secret does the same
     * for its output. Using them produced a shared secret that did not even
     * agree with itself, since make_pub takes raw little-endian bytes and so
     * was already correct while the imports were not. Caught by
     * both_exchanges_agree_both_ways. */
    let mut mine = Curve25519Key::import_private_ex(&clamped(private), false).map_err(wc)?;
    let mut theirs = Curve25519Key::import_public_ex(peer, false).map_err(wc)?;
    let mut out = [0u8; SHARED_SECRET_LEN];
    /* An all-zero result, which a low-order peer point produces, comes back as
     * an error rather than as zeros. Stock rejects the same case, so this is a
     * compatible refusal; the error is what to expect, not a zero check. */
    let size =
        Curve25519Key::shared_secret_ex(&mut mine, &mut theirs, &mut out, false).map_err(wc)?;
    if size != out.len() {
        return Err(WireGuardError::WrongKey);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "dh_tests.rs"]
mod dh_tests;
