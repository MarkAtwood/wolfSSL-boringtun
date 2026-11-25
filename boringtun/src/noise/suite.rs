// Copyright (c) 2026 wolfSSL Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Cipher suites: the primitives and lengths a handshake reads off the suite it
//! is running under, rather than out of compile-time constants.
//!
//! A suite is named by the string that is hashed into the handshake's opening
//! transcript, so the name is not a label for the suite, it *is* the suite as
//! far as the protocol is concerned. Two implementations that have never
//! exchanged configuration derive the same opening state from the same name.
//!
//! Nothing here negotiates. Which suite a peer uses is configuration,
//! distributed out of band, and which suites a device will serve is also
//! configuration. An inbound handshake is matched to a suite by its message
//! length, which is why [`Suite::initiation_len`] and [`Suite::response_len`]
//! exist: the suite's hash and public key lengths give each suite's messages a
//! distinct size, and the receiver knows the length before it knows the sender.
//!
//! See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.

use std::sync::LazyLock;

use digest::{FixedOutput, KeyInit};
use wolfssl_wolfcrypt::aes::GCM;
use wolfssl_wolfcrypt::hmac_mac::{HmacSha256, HmacSha384};
use wolfssl_wolfcrypt::sha::{SHA256, SHA384};

use crate::noise::errors::WireGuardError;

/// The identifier mixed into the opening transcript after the handshake name.
///
/// It distinguishes deployments rather than suites, so every suite here uses
/// the one value, which is what every wolfGuard in the field computes with.
pub const IDENTIFIER: &[u8] = b"WolfGuard v1 info@wolfssl.com";

/// The handshake name of the deployed suite.
///
/// It is not parseable: it says SECP256R1 where the registries say P-256, and
/// AesGcm where they say AEAD_AES_256_GCM. Its primitives are therefore stated
/// below rather than read out of the name, and the bytes are frozen by
/// deployment because a peer in the field hashes exactly these.
pub const LEGACY_NAME: &[u8] = b"Noise_IKpsk2_SECP256R1_AesGcm_SHA256";

/// The handshake name of a second suite, differing from the deployed one only
/// in its hash.
///
/// This is the dynamic naming form, where the primitives can be read out of the
/// name. It is the same name the Go implementation uses for this suite, so the
/// two interoperate.
pub const SHA384_NAME: &[u8] = b":P-256:HKDF-SHA-384:AEAD_AES_256_GCM";

/// The largest hash output any suite here produces, which is what a transcript
/// buffer has to accommodate.
pub const MAX_HASH_LEN: usize = 48;

/// A hash or MAC output, sized for the largest suite and carrying its own
/// length.
///
/// Sizing to the maximum keeps the handshake transcript on the stack, which a
/// per-suite length cannot do with a fixed array type. Carrying the length
/// matters for more than slicing: a digest is hashed into the next transcript
/// step, so a buffer that reported its padding as part of its value would
/// derive different keys from the peer.
#[derive(Clone, Copy)]
pub struct Digest {
    buf: [u8; MAX_HASH_LEN],
    len: usize,
}

impl Digest {
    /// Builds a digest from bytes, which must fit the maximum.
    fn from_slice(src: &[u8]) -> Digest {
        assert!(
            src.len() <= MAX_HASH_LEN,
            "a {} byte digest does not fit the {} byte maximum",
            src.len(),
            MAX_HASH_LEN
        );
        let mut d = Digest {
            buf: [0u8; MAX_HASH_LEN],
            len: src.len(),
        };
        d.buf[..src.len()].copy_from_slice(src);
        d
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        /* The value, not the buffer: printing the padding would misrepresent
         * a short digest as a long one. */
        for b in self.as_slice() {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Deref to the bytes, so a digest can be passed wherever the transcript needs
/// a slice without `.as_slice()` at every call. It is a newtype over bytes with
/// no other meaning, which is the case Deref is for.
impl std::ops::Deref for Digest {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Hashes two inputs in order, with the digest type chosen by the caller.
fn hash2_with<H: digest::Digest>(a: &[u8], b: &[u8]) -> Digest {
    let mut h = H::new();
    h.update(a);
    h.update(b);
    Digest::from_slice(&h.finalize())
}

/// Keyed MAC over a sequence of inputs, with the MAC type chosen by the caller.
///
/// The parts are chained rather than concatenated by the caller so that a
/// transcript step never has to allocate to be hashed.
fn mac_with<M: KeyInit + digest::Update + FixedOutput>(key: &[u8], parts: &[&[u8]]) -> Digest {
    let mut m = M::new_from_slice(key).expect("hmac accepts a key of any length");
    for part in parts {
        digest::Update::update(&mut m, part);
    }
    Digest::from_slice(m.finalize_fixed().as_slice())
}

/// The nonce a suite's AEAD takes, carrying the counter and nothing else.
///
/// The counter sits at offset 4, little endian, in a nonce of the AEAD's own
/// length. That one rule gives AES-GCM the 16 byte nonce deployed wolfGuard
/// uses and ChaCha20-Poly1305 the 12 byte nonce it is defined for, which is why
/// the length comes from the suite rather than a constant: there is no 16 byte
/// variant of ChaCha20-Poly1305 to fall back on.
fn nonce(counter: u64) -> [u8; MAX_AEAD_NONCE_LEN] {
    let mut n = [0u8; MAX_AEAD_NONCE_LEN];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

/// The longest AEAD nonce any suite here takes.
pub const MAX_AEAD_NONCE_LEN: usize = 16;

/// Encrypts in place with AES-256-GCM, appending the tag.
fn aes_gcm_seal(
    nonce_len: usize,
    dst: &mut [u8],
    key: &[u8],
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) {
    let n = nonce(counter);
    let n = &n[..nonce_len];
    let (cipher_out, tag_out) = dst.split_at_mut(plaintext.len());
    let mut gcm = GCM::new().expect("aes-gcm is available");
    gcm.init(key).expect("the suite's key length suits its aead");
    gcm.encrypt(plaintext, cipher_out, n, aad, tag_out)
        .expect("aes-gcm encryption does not fail on valid lengths");
}

/// Authenticates and decrypts AES-256-GCM, where `data` carries the tag.
fn aes_gcm_open(
    nonce_len: usize,
    dst: &mut [u8],
    key: &[u8],
    counter: u64,
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    if data.len() < 16 {
        return Err(WireGuardError::InvalidAeadTag);
    }
    let n = nonce(counter);
    let n = &n[..nonce_len];
    let (body, tag) = data.split_at(data.len() - 16);
    let mut gcm = GCM::new().map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.init(key).map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.decrypt(body, dst, n, aad, tag)
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    Ok(())
}

/// Everything a handshake needs once its suite is known.
///
/// The primitives are function pointers so that a suite is a value rather than
/// a type parameter. The handshake runs under a suite chosen at runtime, from
/// configuration or from an inbound message's length, which a generic parameter
/// cannot express.
pub struct Suite {
    name: &'static [u8],

    /// Hashes two inputs in order. One call covers both `H(x)`, with an empty
    /// second part, and the `H(a || b)` the transcript is built from.
    hash2: fn(&[u8], &[u8]) -> Digest,
    /// Keyed MAC over chained inputs. This is both the HMAC the key derivation
    /// is built from and the MAC that mac1 and mac2 are.
    mac: fn(&[u8], &[&[u8]]) -> Digest,

    /// Hash output length, which is also the transcript length and the width of
    /// the mac1 and mac2 fields.
    pub hash_len: usize,
    /// Wire length of a public key.
    pub public_key_len: usize,
    /// Bytes the AEAD adds to a plaintext.
    pub aead_overhead: usize,
    /// Nonce length the AEAD takes.
    pub aead_nonce_len: usize,
    /// Key length the AEAD takes.
    ///
    /// This is not the hash length, and conflating the two is how a SHA-384
    /// suite would try to drive AES-256 with a 48 byte key. Taking the leading
    /// `aead_key_len` bytes of the key-derivation output is exactly what
    /// HKDF-Expand with that output length produces.
    pub aead_key_len: usize,

    /// Encrypts, appending the tag. The destination is `aead_overhead` bytes
    /// longer than the plaintext.
    aead_seal: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]),
    /// Authenticates and decrypts, where the input carries the tag.
    aead_open: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]) -> Result<(), WireGuardError>,

    /// The opening chaining key, `H(name)`.
    pub initial_chain_key: Digest,
    /// The opening transcript hash, `H(H(name) || identifier)`.
    pub initial_hash: Digest,
}

/// Length of the tai64n timestamp the initiation carries.
pub const TIMESTAMP_LEN: usize = 12;

impl Suite {
    fn new(
        name: &'static [u8],
        hash2: fn(&[u8], &[u8]) -> Digest,
        mac: fn(&[u8], &[&[u8]]) -> Digest,
        public_key_len: usize,
        aead_overhead: usize,
        aead_nonce_len: usize,
        aead_key_len: usize,
        aead_seal: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]),
        aead_open: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]) -> Result<(), WireGuardError>,
    ) -> Suite {
        /* The opening state is derived from the name rather than written out as
         * bytes, which is what lets a second suite exist at all: its chaining
         * key and transcript hash follow from its name with nothing to keep in
         * step by hand. */
        let initial_chain_key = hash2(name, &[]);
        let initial_hash = hash2(initial_chain_key.as_slice(), IDENTIFIER);

        Suite {
            name,
            hash2,
            mac,
            hash_len: initial_chain_key.len(),
            public_key_len,
            aead_overhead,
            aead_nonce_len,
            aead_key_len,
            aead_seal,
            aead_open,
            initial_chain_key,
            initial_hash,
        }
    }

    /// The handshake name, as the bytes that are hashed and that identify this
    /// suite in configuration.
    pub fn name(&self) -> &'static [u8] {
        self.name
    }

    /// `H(a || b)`. Pass an empty `b` for a single-input hash.
    pub fn hash(&self, a: &[u8], b: &[u8]) -> Digest {
        (self.hash2)(a, b)
    }

    /// Keyed MAC over one input.
    pub fn mac(&self, key: &[u8], data: &[u8]) -> Digest {
        (self.mac)(key, &[data])
    }

    /// Keyed MAC over two inputs, chained in order.
    pub fn mac2(&self, key: &[u8], a: &[u8], b: &[u8]) -> Digest {
        (self.mac)(key, &[a, b])
    }

    /// Encrypts with this suite's AEAD under the handshake's zero nonce.
    ///
    /// The nonce is zero because every handshake AEAD key is used exactly once,
    /// which is the existing protocol's property rather than anything this
    /// changes.
    pub fn seal(&self, dst: &mut [u8], key: &[u8], counter: u64, plaintext: &[u8], aad: &[u8]) {
        (self.aead_seal)(self.aead_nonce_len, dst, key, counter, plaintext, aad)
    }

    /// Authenticates and decrypts with this suite's AEAD.
    pub fn open(
        &self,
        dst: &mut [u8],
        key: &[u8],
        counter: u64,
        data: &[u8],
        aad: &[u8],
    ) -> Result<(), WireGuardError> {
        (self.aead_open)(self.aead_nonce_len, dst, key, counter, data, aad)
    }

    /// Wire length of a handshake initiation under this suite.
    ///
    /// Four bytes of type, four of sender index, the ephemeral public key, the
    /// encrypted static public key, the encrypted timestamp, then mac1 and
    /// mac2. Every term but the first two comes from the suite.
    pub fn initiation_len(&self) -> usize {
        4 + 4
            + self.public_key_len
            + (self.public_key_len + self.aead_overhead)
            + (TIMESTAMP_LEN + self.aead_overhead)
            + 2 * self.hash_len
    }

    /// Wire length of a handshake response under this suite.
    pub fn response_len(&self) -> usize {
        4 + 4 + 4 + self.public_key_len + self.aead_overhead + 2 * self.hash_len
    }

    /// Offset of the mac1 field, which is also the number of leading bytes mac1
    /// is computed over.
    ///
    /// Measured forwards from the start of the message, not backwards from its
    /// end. Backwards is how this was written in every implementation of this
    /// protocol, as a subtraction of two hardcoded MAC widths, and it is wrong
    /// for any suite whose hash is not the one those constants were written
    /// for. It is wrong in the same way on both ends, so the two agree with
    /// each other and the handshake completes with mac1 straddling the
    /// mac1/mac2 boundary.
    pub fn mac1_offset(&self, message_len: usize) -> usize {
        message_len - 2 * self.hash_len
    }

    /// Offset of the mac2 field, which is also the number of leading bytes mac2
    /// is computed over.
    pub fn mac2_offset(&self, message_len: usize) -> usize {
        message_len - self.hash_len
    }
}

impl std::fmt::Debug for Suite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        /* The name is the suite, as far as the protocol is concerned. */
        write!(f, "{}", String::from_utf8_lossy(self.name))
    }
}

/// The deployed suite: P-256, HKDF-SHA-256, AES-256-GCM.
pub static LEGACY: LazyLock<Suite> = LazyLock::new(|| {
    Suite::new(
        LEGACY_NAME,
        hash2_with::<SHA256>,
        mac_with::<HmacSha256>,
        65,
        16,
        16,
        32,
        aes_gcm_seal,
        aes_gcm_open,
    )
});

/// A second suite differing only in its hash, so its messages differ in length
/// from the deployed suite's and the two can be told apart on the wire.
pub static SHA384: LazyLock<Suite> = LazyLock::new(|| {
    Suite::new(
        SHA384_NAME,
        hash2_with::<SHA384>,
        mac_with::<HmacSha384>,
        65,
        16,
        16,
        32,
        aes_gcm_seal,
        aes_gcm_open,
    )
});

/// The suites this build can resolve.
///
/// A build that does not list a suite cannot speak it, which is the property
/// that lets a FIPS build ship without non-approved algorithms rather than
/// merely declining to use them.
pub fn all() -> [&'static Suite; 2] {
    [&LEGACY, &SHA384]
}

/// Resolves a handshake name to a suite.
pub fn by_name(name: &[u8]) -> Option<&'static Suite> {
    all().iter().copied().find(|s| s.name() == name)
}

/// Resolves an inbound initiation's length to the suite that frames it.
///
/// Length is a weak discriminator and this is deliberately the narrow version
/// of the problem. It is exactly equivalent to the single-constant equality
/// check it replaces while one suite is served, and it is correct whenever the
/// served suites differ in message length, which these two do, 246 against 278.
/// Two suites of equal length cannot be told apart this way, which is what
/// [`check_no_length_collisions`] exists to catch.
pub fn by_initiation_len(len: usize) -> Option<&'static Suite> {
    all().iter().copied().find(|s| s.initiation_len() == len)
}

/// Resolves an inbound response's length to the suite that frames it.
pub fn by_response_len(len: usize) -> Option<&'static Suite> {
    all().iter().copied().find(|s| s.response_len() == len)
}

/// Reports whether two served suites would frame messages of the same length.
///
/// A collision is not a tie to be broken, it is a suite that can never be
/// reached: every message of that length would be decoded under whichever suite
/// the search happens to reach first. There is nothing to check at build time,
/// since the lengths follow from the suites' own primitives, so it is checked
/// here and asserted by the tests.
pub fn check_no_length_collisions() -> Result<(), WireGuardError> {
    let suites = all();
    for (i, a) in suites.iter().enumerate() {
        for b in suites.iter().skip(i + 1) {
            if a.initiation_len() == b.initiation_len() || a.response_len() == b.response_len() {
                return Err(WireGuardError::InvalidPacket);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The opening state of the deployed suite, as it was written out by hand
    /// before this module derived it.
    ///
    /// These are the oracle, and they are not this code's own output. They were
    /// transcribed from the constants the implementation shipped with, and they
    /// agree independently with the Go implementation, which derives them at
    /// runtime, and with the C module, which computes them at init. A
    /// derivation that reproduces them is deriving the same protocol.
    const DEPLOYED_CHAIN_KEY: [u8; 32] = [
        0x08, 0x2D, 0xAF, 0xE0, 0xB1, 0x9F, 0xEE, 0x70, 0x6A, 0x69, 0xF2, 0xB9, 0x5C, 0xA6, 0xE1,
        0x36, 0x9F, 0xAB, 0xD5, 0x36, 0x5F, 0x0E, 0x91, 0x62, 0x25, 0x74, 0x73, 0x5B, 0x7F, 0x24,
        0xBE, 0x48,
    ];
    const DEPLOYED_HASH: [u8; 32] = [
        0x05, 0xB6, 0x88, 0xC3, 0xB9, 0x6E, 0xC7, 0x79, 0x40, 0x77, 0x80, 0xBA, 0xEC, 0xBF, 0x19,
        0x8E, 0x39, 0xA1, 0x3D, 0x2C, 0x42, 0x74, 0x45, 0xEF, 0x28, 0x39, 0xCB, 0x5E, 0x21, 0x1B,
        0x6A, 0x00,
    ];

    /// Deriving the opening state from the suite's name has to reproduce the
    /// bytes the deployed build hardcoded, or this change has silently moved
    /// every peer in the field onto a different protocol.
    #[test]
    fn deployed_opening_state_is_unchanged() {
        assert_eq!(
            LEGACY.initial_chain_key.as_slice(),
            &DEPLOYED_CHAIN_KEY[..],
            "the derived chaining key does not match the deployed one"
        );
        assert_eq!(
            LEGACY.initial_hash.as_slice(),
            &DEPLOYED_HASH[..],
            "the derived transcript hash does not match the deployed one"
        );
    }

    /// A second suite must not share the first's opening state, or the two would
    /// be the same protocol under two names.
    #[test]
    fn suites_have_distinct_opening_state() {
        assert_ne!(
            LEGACY.initial_chain_key.as_slice(),
            SHA384.initial_chain_key.as_slice()
        );
        assert_eq!(LEGACY.hash_len, 32);
        assert_eq!(SHA384.hash_len, 48);
    }

    /// The message lengths these suites frame. The deployed pair is the
    /// cross-implementation oracle: the Go tree's tests and the C module's
    /// struct arithmetic both give 246 and 157.
    #[test]
    fn message_lengths_match_the_other_implementations() {
        assert_eq!(LEGACY.initiation_len(), 246);
        assert_eq!(LEGACY.response_len(), 157);
        /* The SHA-384 suite adds 16 bytes to each of mac1 and mac2. */
        assert_eq!(SHA384.initiation_len(), 278);
        assert_eq!(SHA384.response_len(), 189);
    }

    #[test]
    fn served_suites_are_distinguishable_by_length() {
        check_no_length_collisions().expect("the served suites collide in message length");
        assert_eq!(
            by_initiation_len(246).map(|s| s.name()),
            Some(LEGACY_NAME),
            "a 246 byte initiation did not route to the deployed suite"
        );
        assert_eq!(
            by_initiation_len(278).map(|s| s.name()),
            Some(SHA384_NAME)
        );
        assert_eq!(by_initiation_len(247).map(|s| s.name()), None);
        assert_eq!(by_response_len(157).map(|s| s.name()), Some(LEGACY_NAME));
        assert_eq!(by_response_len(189).map(|s| s.name()), Some(SHA384_NAME));
    }

    /// The MAC fields have to land where the suite says, measured forwards.
    #[test]
    fn mac_offsets_follow_the_suite() {
        for s in all() {
            let len = s.initiation_len();
            assert_eq!(s.mac2_offset(len) - s.mac1_offset(len), s.hash_len);
            assert_eq!(len - s.mac2_offset(len), s.hash_len);
        }
        /* The deployed suite's offsets, written out, so this fails if the
         * arithmetic drifts rather than only being self-consistent. */
        assert_eq!(LEGACY.mac1_offset(246), 182);
        assert_eq!(LEGACY.mac2_offset(246), 214);
        assert_eq!(SHA384.mac1_offset(278), 182);
        assert_eq!(SHA384.mac2_offset(278), 230);
    }

    #[test]
    fn names_resolve() {
        assert_eq!(by_name(LEGACY_NAME).map(|s| s.hash_len), Some(32));
        assert_eq!(by_name(SHA384_NAME).map(|s| s.hash_len), Some(48));
        assert!(by_name(b"Noise_IKpsk2_nonsense").is_none());
    }
}
