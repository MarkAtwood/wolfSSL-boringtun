// Copyright (c) 2026 wolfSSL Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Tests for the key exchanges, against oracles that are not wolfCrypt.
//!
//! Its own file because `dh.rs` is all unsafe-adjacent FFI glue and these are
//! long: the X25519 vectors come from `oracles/stock-primitives-oracle.py` in
//! the WOLFGUARD-AGILITY project, computed with pyca/cryptography, and the
//! P-256 side is checked for self-consistency plus the properties that make it
//! a key exchange at all.
//!
//! A wolfCrypt X25519 compared against a wolfCrypt X25519 agrees with itself
//! whatever it computes, which is the shape of three bugs in this epic.

use crate::noise::dh::{self, PRIVATE_KEY_LEN};
use crate::noise::publickey::PublicKey;

/// Known answers from oracles/stock-primitives-oracle.py, pyca/cryptography
/// 41.0.7. Regenerate with: python3 -I oracles/stock-primitives-oracle.py
const KAT_ALICE_PRIV: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const KAT_ALICE_PUB: &str = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c";
const KAT_BOB_PRIV: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const KAT_BOB_PUB: &str = "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b";
const KAT_SHARED: &str = "a84dc7c3c8f058b1b2dc4cd1e9b5dc0a7987f88b6a9564cde3391fc421159e77";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..=i * 2 + 1], 16).expect("hex"))
        .collect()
}

/// X25519 against an external oracle, both halves and both directions.
///
/// The public keys and the shared secret are asserted separately so a failure
/// says which is wrong. A byte-reversed shared secret, which the wrong
/// endianness would produce, fails the second check while the first still
/// passes.
#[test]
fn x25519_matches_an_external_oracle() {
    let (apriv, apub) = (unhex(KAT_ALICE_PRIV), unhex(KAT_ALICE_PUB));
    let (bpriv, bpub) = (unhex(KAT_BOB_PRIV), unhex(KAT_BOB_PUB));
    let want = unhex(KAT_SHARED);

    for (who, priv_, pub_) in [("alice", &apriv, &apub), ("bob", &bpriv, &bpub)] {
        let got = (dh::X25519.public)(priv_).expect("public key");
        assert_eq!(got.as_bytes(), &pub_[..], "{who} public key");
        assert_eq!(got.len(), 32, "{who} key is not 32 bytes");
    }

    for (who, priv_, peer) in [("alice", &apriv, &bpub), ("bob", &bpriv, &apub)] {
        let got = (dh::X25519.shared)(priv_, peer).expect("shared secret");
        assert_eq!(&got[..], &want[..], "{who}'s shared secret");
    }
}

/// An unclamped private key must be accepted, because every other
/// implementation accepts one.
///
/// wolfCrypt REFUSES an unclamped scalar: curve25519_priv_clamp_check returns
/// ECC_BAD_ARG_E before any arithmetic. pyca and x/crypto clamp silently inside
/// the multiplication and so take any 32 bytes, and stock WireGuard clamps the
/// key it stores. Without clamping here wolfGuard would reject a private key
/// every stock peer regards as valid, and the oracle's keys above are exactly
/// such keys.
#[test]
fn x25519_accepts_an_unclamped_private_key() {
    let raw = unhex(KAT_ALICE_PRIV);
    assert!(
        raw[0] & 7 != 0 || raw[31] & 192 != 64,
        "the oracle's key is already clamped, so this proves nothing"
    );

    let from_raw = (dh::X25519.public)(&raw).expect("an unclamped key was refused");
    assert_eq!(from_raw.as_bytes(), &unhex(KAT_ALICE_PUB)[..]);

    let mut clamped = raw.clone();
    clamped[0] &= 248;
    clamped[31] = (clamped[31] & 127) | 64;
    let from_clamped = (dh::X25519.public)(&clamped).expect("a clamped key was refused");
    assert_eq!(
        from_raw, from_clamped,
        "clamping changed the public key, so it is not idempotent here"
    );
}

/// Both exchanges agree with themselves, which is the property a handshake
/// actually rests on: each side derives the same secret from the other's key.
#[test]
fn both_exchanges_agree_both_ways() {
    for (name, d) in [("p256", &dh::P256), ("x25519", &dh::X25519)] {
        let a = (d.generate)().expect("generate");
        let b = (d.generate)().expect("generate");
        let apub = (d.public)(&a).expect("public");
        let bpub = (d.public)(&b).expect("public");

        assert_eq!(apub.len(), d.public_key_len, "{name} key length");
        assert_ne!(apub, bpub, "{name} generated the same key twice");

        let ab = (d.shared)(&a, &bpub).expect("shared");
        let ba = (d.shared)(&b, &apub).expect("shared");
        assert_eq!(ab, ba, "{name} does not agree with itself");
    }
}

/// The two curves are genuinely different, and a key from one is refused by the
/// other.
///
/// This is the check that catches a suite wired to the wrong exchange. Both
/// generate a 32 byte private key, so a private key alone cannot tell them
/// apart; the public key length can, and a cross-curve public key must not be
/// silently accepted.
#[test]
fn the_curves_do_not_accept_each_others_keys() {
    assert_eq!(dh::P256.public_key_len, 65);
    assert_eq!(dh::X25519.public_key_len, 32);

    let p = (dh::P256.generate)().expect("generate");
    let x = (dh::X25519.generate)().expect("generate");
    let ppub = (dh::P256.public)(&p).expect("public");
    let xpub = (dh::X25519.public)(&x).expect("public");

    assert!(
        (dh::X25519.shared)(&x, &ppub).is_err(),
        "X25519 accepted a 65 byte P-256 point"
    );
    assert!(
        (dh::P256.shared)(&p, &xpub).is_err(),
        "P-256 accepted a 32 byte X25519 key"
    );
}

/// A wrong-length private key is refused rather than panicking.
#[test]
fn a_wrong_length_private_key_is_refused() {
    for d in [&dh::P256, &dh::X25519] {
        assert!((d.public)(&[0u8; PRIVATE_KEY_LEN - 1]).is_err());
        assert!((d.public)(&[0u8; PRIVATE_KEY_LEN + 1]).is_err());
        let ok = (d.generate)().expect("generate");
        let pub_ = (d.public)(&ok).expect("public");
        assert!((d.shared)(&[0u8; PRIVATE_KEY_LEN - 1], &pub_).is_err());
    }
}

/// A public key carries its length, so a suite's keys are used to THEIR length.
#[test]
fn a_public_key_from_either_curve_round_trips() {
    for d in [&dh::P256, &dh::X25519] {
        let priv_ = (d.generate)().expect("generate");
        let pub_ = (d.public)(&priv_).expect("public");
        let again = PublicKey::from_slice(pub_.as_bytes()).expect("round trip");
        assert_eq!(pub_, again);
        assert_eq!(again.len(), d.public_key_len);
    }
}
