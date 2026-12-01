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
#[cfg(any(test, feature = "stock-interop"))]
use wolfssl_wolfcrypt::blake2::{BLAKE2s, BLAKE2sHmac};
#[cfg(any(test, feature = "stock-interop"))]
use wolfssl_wolfcrypt::blake2_digest::Blake2s256;
#[cfg(any(test, feature = "stock-interop"))]
use wolfssl_wolfcrypt::chacha20_poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use wolfssl_wolfcrypt::hmac_mac::{HmacSha256, HmacSha384};
use wolfssl_wolfcrypt::sha::{SHA256, SHA384};

use crate::noise::dh::{self, Dh};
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

/// Stock WireGuard's construction string, and its identifier.
///
/// The second of the two frozen names that travel with no name on the wire.
/// Its vocabulary is no more the registry's than the legacy string's is: it
/// says 25519 where the registries say X25519, ChaChaPoly where they say
/// AEAD_CHACHA20_POLY1305, and BLAKE2s where they say HKDF-BLAKE2S-256.
///
/// The identifier is NOT a deployment choice. Stock hashes exactly these bytes
/// into its opening transcript, upstream declaring them as a 34 byte array with
/// no terminator, so a device substituting its own computes a different
/// transcript and completes no handshake with any stock peer.
pub const STOCK_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const STOCK_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// The handshake name of a suite whose AEAD is ChaCha20-Poly1305, which is the
/// same name the Go implementation registers for its own tests.
///
/// It is `cfg(test)` rather than served, for two reasons that agree.
/// ChaCha20-Poly1305 is not FIPS 140-3 approved, and what this design rests on
/// is that a FIPS build does not contain a non-approved algorithm rather than
/// declining to use one, so it has no place in a shipped binary. It also could
/// not be served alongside the suites above even if it were approved: pairing
/// ChaCha20-Poly1305 with SHA-384 frames messages of exactly the length the
/// served SHA-384 suite frames, and
/// `tests::the_chacha_suite_could_not_join_the_served_set` asserts that rather
/// than leaving it a claim.
#[cfg(test)]
pub const CHACHA20_NAME: &[u8] = b":P-256:HKDF-SHA-384:AEAD_CHACHA20_POLY1305";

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
    ///
    /// Visible to the crate because a cookie is MAC-sized material that the
    /// handshake has to hold: it arrives sealed, is opened into a suite-sized
    /// buffer, and is then kept as the key mac2 is computed under.
    pub(crate) fn from_slice(src: &[u8]) -> Digest {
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

/// Keyed BLAKE2s at 128 bits: stock WireGuard's mac1 and mac2 primitive.
///
/// Hand written rather than `mac_with::<Blake2sMac128>` because that wrapper
/// declares its key size as exactly 32 bytes, and mac2's key is the COOKIE,
/// which is mac-sized and so 16 under this suite. BLAKE2s itself takes any key
/// from 1 to 32 bytes, which is what stock relies on:
/// blake2s(mac2, message, cookie, 16, len, 16).
#[cfg(any(test, feature = "stock-interop"))]
fn blake2s_keyed_mac(key: &[u8], parts: &[&[u8]]) -> Digest {
    let mut h = BLAKE2s::new_with_key(STOCK_MAC_LEN, key)
        .expect("blake2s takes a key of 1 to 32 bytes");
    for part in parts {
        h.update(part).expect("blake2s update cannot fail on a slice");
    }
    let mut out = [0u8; STOCK_MAC_LEN];
    h.finalize(&mut out).expect("blake2s finalize");
    Digest::from_slice(&out)
}

/// Stock WireGuard's MAC field width, which is also its cookie length.
#[cfg(any(test, feature = "stock-interop"))]
pub const STOCK_MAC_LEN: usize = 16;

/// HMAC-BLAKE2s, the primitive stock WireGuard's key derivation is built from.
///
/// Hand written rather than `mac_with::<M>` because the wolfcrypt wrapper does
/// not expose HMAC-BLAKE2s as a `digest` MAC, only as its own `BLAKE2sHmac`
/// type. Note that wolfCrypt's Final takes the key a SECOND time, which is the
/// C API's shape and not a mistake here.
#[cfg(any(test, feature = "stock-interop"))]
fn blake2s_hmac(key: &[u8], parts: &[&[u8]]) -> Digest {
    let mut h = BLAKE2sHmac::new(key).expect("hmac-blake2s accepts a key of any length");
    for part in parts {
        h.update(part).expect("hmac-blake2s update cannot fail on a slice");
    }
    let mut out = [0u8; BLAKE2sHmac::DIGEST_SIZE];
    h.finalize(key, &mut out).expect("hmac-blake2s finalize");
    Digest::from_slice(&out)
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

/// Seals a cookie with AES-256-GCM, appending the tag.
///
/// Separate from `aes_gcm_seal` because a cookie reply's nonce is RANDOM, not
/// a counter: it is the only nonce on the wire, and the key is derived from the
/// responder's static public key and so is the same for every reply the device
/// ever sends.
fn aes_gcm_cookie_seal(
    dst: &mut [u8],
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    let (cipher_out, tag_out) = dst.split_at_mut(plaintext.len());
    let mut gcm = GCM::new().map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.init(key).map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.encrypt(plaintext, cipher_out, nonce, aad, tag_out)
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    Ok(())
}

/// Opens a cookie sealed with AES-256-GCM, where `data` carries the tag.
fn aes_gcm_cookie_open(
    dst: &mut [u8],
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    if data.len() < AEAD_TAG_LEN {
        return Err(WireGuardError::InvalidAeadTag);
    }
    let (body, tag) = data.split_at(data.len() - AEAD_TAG_LEN);
    let mut gcm = GCM::new().map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.init(key).map_err(|_| WireGuardError::InvalidAeadTag)?;
    gcm.decrypt(body, dst, nonce, aad, tag)
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    Ok(())
}

/// Seals a cookie with XChaCha20-Poly1305, which is what stock WireGuard uses
/// for this one message.
///
/// XCHACHA, not ChaCha20. It derives a subkey from the first 16 nonce bytes and
/// then runs ChaCha20 with the remaining 8, which is what lets the nonce be 24
/// bytes and random rather than 12 and a counter. It is the reason a stock
/// cookie reply is 64 bytes and not 52.
#[cfg(any(test, feature = "stock-interop"))]
fn xchacha20_poly1305_cookie_seal(
    dst: &mut [u8],
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    XChaCha20Poly1305::encrypt(key, nonce, aad, plaintext, dst)
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

/// Opens a cookie sealed with XChaCha20-Poly1305, where `data` carries the tag.
#[cfg(any(test, feature = "stock-interop"))]
fn xchacha20_poly1305_cookie_open(
    dst: &mut [u8],
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    XChaCha20Poly1305::decrypt(key, nonce, aad, data, dst)
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

/// The tag length every AEAD here adds.
const AEAD_TAG_LEN: usize = 16;

/// Encrypts in place with ChaCha20-Poly1305, appending the tag.
///
/// Its nonce is 12 bytes where AES-GCM's is 16, and there is no 16 byte variant
/// to fall back on, which is what makes `aead_nonce_len` load bearing rather
/// than a field every suite happens to agree on.
#[cfg(any(test, feature = "stock-interop"))]
fn chacha20_poly1305_seal(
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
    ChaCha20Poly1305::encrypt(key, n, aad, plaintext, cipher_out, tag_out)
        .expect("chacha20-poly1305 encryption does not fail on valid lengths");
}

/// Authenticates and decrypts ChaCha20-Poly1305, where `data` carries the tag.
#[cfg(any(test, feature = "stock-interop"))]
fn chacha20_poly1305_open(
    nonce_len: usize,
    dst: &mut [u8],
    key: &[u8],
    counter: u64,
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    if data.len() < ChaCha20Poly1305::AUTH_TAG_SIZE {
        return Err(WireGuardError::InvalidAeadTag);
    }
    let n = nonce(counter);
    let n = &n[..nonce_len];
    let (body, tag) = data.split_at(data.len() - ChaCha20Poly1305::AUTH_TAG_SIZE);
    ChaCha20Poly1305::decrypt(key, n, aad, body, tag, dst)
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
    /// Keyed MAC over chained inputs, for the KEY DERIVATION only.
    ///
    /// HKDF is HMAC, and every step of the transcript chain goes through this.
    /// It is not what fills mac1 and mac2: see `mac`.
    hmac: fn(&[u8], &[&[u8]]) -> Digest,
    /// Keyed MAC over chained inputs, for the mac1 and mac2 FIELDS only.
    ///
    /// Separate from `hmac` because stock WireGuard's two differ: its key
    /// derivation is HMAC-BLAKE2s and its mac1 is keyed BLAKE2s truncated to
    /// 128 bits, which is not an HMAC at all. Every suite wolfGuard has shipped
    /// uses one primitive for both, so one field served until a suite needed
    /// two, and `hmac` cannot be the one that moves.
    mac: fn(&[u8], &[&[u8]]) -> Digest,

    /// Hash output length, which is also the transcript length.
    pub hash_len: usize,
    /// Width of the mac1 and mac2 fields, and so of `mac`'s output.
    ///
    /// NOT the hash length. Stock WireGuard hashes to 32 bytes and MACs to 16,
    /// and taking this from the hash is what makes an implementation frame a
    /// 180 byte initiation where stock frames 148.
    pub mac_len: usize,
    /// This suite's key exchange.
    ///
    /// The last primitive family to get a slot here. It was three hardcoded
    /// P-256 calls, one of them in a module named `x25519` that computed
    /// P-256. The key exchange is still identity, a device having one static
    /// key pair, but the CURVE is now the suite's rather than the build's.
    dh: &'static Dh,

    /// Wire length of a public key, which is the key exchange's.
    pub public_key_len: usize,
    /// Bytes the AEAD adds to a plaintext.
    pub aead_overhead: usize,
    /// Nonce length the AEAD takes.
    pub aead_nonce_len: usize,
    /// Nonce length the COOKIE AEAD takes, which is not always the handshake
    /// AEAD's.
    ///
    /// The cookie reply is the only message carrying a nonce on the wire. Stock
    /// WireGuard seals it with XChaCha20-Poly1305 at 24 bytes while its
    /// handshake AEAD takes 12.
    pub cookie_nonce_len: usize,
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

    /// Seals a cookie. Its nonce is random rather than a counter.
    cookie_seal: fn(&mut [u8], &[u8], &[u8], &[u8], &[u8]) -> Result<(), WireGuardError>,
    /// Opens a cookie, where the input carries the tag.
    cookie_open: fn(&mut [u8], &[u8], &[u8], &[u8], &[u8]) -> Result<(), WireGuardError>,

    /// The opening chaining key, `H(name)`.
    pub initial_chain_key: Digest,
    /// The opening transcript hash, `H(H(name) || identifier)`.
    pub initial_hash: Digest,
}

/// Length of the tai64n timestamp the initiation carries.
pub const TIMESTAMP_LEN: usize = 12;

/// What a suite is made of, as named fields.
///
/// A struct rather than arguments to `Suite::new`, which had reached nine
/// positional values and read `65, 16, 16, 32` at every call site. Three more
/// were needed for stock WireGuard and the next suite will want its own.
pub struct Spec {
    pub name: &'static [u8],
    /// The identifier mixed into the opening transcript after the name.
    ///
    /// Per suite, not per build. For every wolfGuard suite this is the
    /// deployment constant, which is what it was always for; stock WireGuard's
    /// is part of its construction and cannot be chosen.
    pub identifier: &'static [u8],
    pub hash2: fn(&[u8], &[u8]) -> Digest,
    /// The key derivation's HMAC.
    pub hmac: fn(&[u8], &[&[u8]]) -> Digest,
    /// The mac1 and mac2 field MAC, which is a different primitive in at least
    /// one suite.
    pub mac: fn(&[u8], &[&[u8]]) -> Digest,
    /// Width of the mac1 and mac2 fields. Stated rather than taken from the
    /// hash, because for stock WireGuard the two differ.
    pub mac_len: usize,
    /// The key exchange. Its public key length is the suite's, so there is no
    /// separate field that could disagree with it.
    pub dh: &'static Dh,
    pub aead_overhead: usize,
    pub aead_nonce_len: usize,
    pub aead_key_len: usize,
    pub aead_seal: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]),
    pub aead_open: fn(usize, &mut [u8], &[u8], u64, &[u8], &[u8]) -> Result<(), WireGuardError>,
    /// The COOKIE AEAD's nonce length and its two operations. Usually the same
    /// construction as the handshake AEAD, and in every wolfGuard suite it is.
    pub cookie_nonce_len: usize,
    pub cookie_seal: fn(&mut [u8], &[u8], &[u8], &[u8], &[u8]) -> Result<(), WireGuardError>,
    pub cookie_open: fn(&mut [u8], &[u8], &[u8], &[u8], &[u8]) -> Result<(), WireGuardError>,
}

impl Suite {
    fn new(spec: Spec) -> Suite {
        /* The opening state is derived from the name rather than written out as
         * bytes, which is what lets a second suite exist at all: its chaining
         * key and transcript hash follow from its name with nothing to keep in
         * step by hand. */
        let initial_chain_key = (spec.hash2)(spec.name, &[]);
        let initial_hash = (spec.hash2)(initial_chain_key.as_slice(), spec.identifier);

        /* A MAC wider than the transcript would overrun every buffer sized by
         * MAX_HASH_LEN, and one of zero width would make the MAC fields
         * vanish. Checked here because a suite is built once, at startup, and
         * because the alternative is discovering it as a slice panic on an
         * unauthenticated packet. */
        assert!(
            spec.mac_len > 0 && spec.mac_len <= initial_chain_key.len(),
            "a suite's mac must be between 1 byte and its hash length"
        );

        Suite {
            name: spec.name,
            hash2: spec.hash2,
            hmac: spec.hmac,
            mac: spec.mac,
            hash_len: initial_chain_key.len(),
            mac_len: spec.mac_len,
            dh: spec.dh,
            public_key_len: spec.dh.public_key_len,
            aead_overhead: spec.aead_overhead,
            aead_nonce_len: spec.aead_nonce_len,
            aead_key_len: spec.aead_key_len,
            aead_seal: spec.aead_seal,
            aead_open: spec.aead_open,
            cookie_nonce_len: spec.cookie_nonce_len,
            cookie_seal: spec.cookie_seal,
            cookie_open: spec.cookie_open,
            initial_chain_key,
            initial_hash,
        }
    }

    /// The handshake name, as the bytes that are hashed and that identify this
    /// suite in configuration.
    pub fn name(&self) -> &'static [u8] {
        self.name
    }

    /// This suite's key exchange.
    pub fn dh(&self) -> &'static Dh {
        self.dh
    }

    /// `H(a || b)`. Pass an empty `b` for a single-input hash.
    pub fn hash(&self, a: &[u8], b: &[u8]) -> Digest {
        (self.hash2)(a, b)
    }

    /// The key derivation's HMAC over one input.
    pub fn hmac(&self, key: &[u8], data: &[u8]) -> Digest {
        (self.hmac)(key, &[data])
    }

    /// The key derivation's HMAC over two inputs, chained in order.
    pub fn hmac2(&self, key: &[u8], a: &[u8], b: &[u8]) -> Digest {
        (self.hmac)(key, &[a, b])
    }

    /// The mac1 and mac2 field MAC over one input.
    ///
    /// Distinct from [`Suite::hmac`]. Using that one here would compute a
    /// perfectly correct MAC of the wrong construction, and the only symptom
    /// would be a peer rejecting mac1, which looks exactly like a wrong key.
    pub fn mac(&self, key: &[u8], data: &[u8]) -> Digest {
        (self.mac)(key, &[data])
    }

    /// The mac1 and mac2 field MAC over two inputs, chained in order.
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
    /// Does this suite announce itself on the wire?
    ///
    /// A dynamic name leads with a colon; the two frozen construction strings
    /// do not, and no legacy string can begin with one. That single character
    /// separates the named world from the frozen one with no table.
    pub fn carries_wire_name(&self) -> bool {
        self.name.first() == Some(&NAME_LEAD)
    }

    /// The length an initiation of this suite has ON THE WIRE, which for a
    /// named suite is longer than the message framed below: the name and its
    /// length byte ride after the MACs.
    pub fn framed_initiation_len(&self) -> usize {
        if !self.carries_wire_name() {
            return self.initiation_len();
        }
        self.initiation_len() + self.name.len() + 1
    }

    pub fn initiation_len(&self) -> usize {
        4 + 4
            + self.public_key_len
            + (self.public_key_len + self.aead_overhead)
            + (TIMESTAMP_LEN + self.aead_overhead)
            + 2 * self.mac_len
    }

    /// Length of a cookie, which is this suite's MAC length.
    ///
    /// There is no separate quantity. A cookie IS a MAC output: the responder
    /// computes it as a keyed hash of the source address under its own rotating
    /// secret, and mac2 is then keyed BY it. Its other role, as that key,
    /// constrains nothing, since both HMAC and keyed BLAKE2s take arbitrary key
    /// lengths.
    ///
    /// The rule predicts rather than fits. Stock WireGuard is 16 and 16, the
    /// deployed suite is 32 and 32, neither chosen by us, and applying it to
    /// stock gives a 64 byte cookie reply, which is upstream's number arrived
    /// at without being told.
    pub fn cookie_len(&self) -> usize {
        self.mac_len
    }

    /// Wire length of a cookie reply under this suite.
    ///
    /// Four bytes of type, four of receiver index, the nonce, then the sealed
    /// cookie. 64 under stock, 72 under the deployed suite, 88 under SHA-384.
    /// This was a single constant, 72, for every suite.
    pub fn cookie_reply_len(&self) -> usize {
        4 + 4 + self.cookie_nonce_len + self.cookie_len() + self.aead_overhead
    }

    /// Seals a cookie under this suite's cookie AEAD.
    pub fn seal_cookie(
        &self,
        dst: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(), WireGuardError> {
        (self.cookie_seal)(dst, key, nonce, plaintext, aad)
    }

    /// Opens a cookie sealed under this suite's cookie AEAD.
    pub fn open_cookie(
        &self,
        dst: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        data: &[u8],
        aad: &[u8],
    ) -> Result<(), WireGuardError> {
        (self.cookie_open)(dst, key, nonce, data, aad)
    }

    /// Wire length of a handshake response under this suite.
    pub fn response_len(&self) -> usize {
        4 + 4 + 4 + self.public_key_len + self.aead_overhead + 2 * self.mac_len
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
        message_len - 2 * self.mac_len
    }

    /// Offset of the mac2 field, which is also the number of leading bytes mac2
    /// is computed over.
    pub fn mac2_offset(&self, message_len: usize) -> usize {
        message_len - self.mac_len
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
    Suite::new(Spec {
        name: LEGACY_NAME,
        identifier: IDENTIFIER,
        hash2: hash2_with::<SHA256>,
        hmac: mac_with::<HmacSha256>,
        /* One primitive in both MAC roles, at the hash's full width, which is
         * what every deployed wolfGuard does. */
        mac: mac_with::<HmacSha256>,
        mac_len: 32,
        dh: &dh::P256,
        aead_overhead: 16,
        aead_nonce_len: 16,
        aead_key_len: 32,
        aead_seal: aes_gcm_seal,
        aead_open: aes_gcm_open,
        /* One construction for both AEAD roles: deployed wolfGuard seals a
         * cookie reply with the same AES-GCM, at the same 16 byte nonce, as
         * the handshake. */
        cookie_nonce_len: 16,
        cookie_seal: aes_gcm_cookie_seal,
        cookie_open: aes_gcm_cookie_open,
    })
});

/// A second suite differing only in its hash, so its messages differ in length
/// from the deployed suite's and the two can be told apart on the wire.
pub static SHA384: LazyLock<Suite> = LazyLock::new(|| {
    Suite::new(Spec {
        name: SHA384_NAME,
        identifier: IDENTIFIER,
        hash2: hash2_with::<SHA384>,
        hmac: mac_with::<HmacSha384>,
        mac: mac_with::<HmacSha384>,
        mac_len: 48,
        dh: &dh::P256,
        aead_overhead: 16,
        aead_nonce_len: 16,
        aead_key_len: 32,
        aead_seal: aes_gcm_seal,
        aead_open: aes_gcm_open,
        cookie_nonce_len: 16,
        cookie_seal: aes_gcm_cookie_seal,
        cookie_open: aes_gcm_cookie_open,
    })
});

/// A suite whose AEAD is neither the deployed one nor the same cipher under
/// another name, used to prove that the AEAD a handshake runs under really is
/// read off its suite.
///
/// It differs from [`SHA384`] in the AEAD alone, so anything that behaves
/// differently between the two is the AEAD dispatch and nothing else.
#[cfg(test)]
pub static CHACHA20: LazyLock<Suite> = LazyLock::new(|| {
    Suite::new(Spec {
        name: CHACHA20_NAME,
        identifier: IDENTIFIER,
        hash2: hash2_with::<SHA384>,
        hmac: mac_with::<HmacSha384>,
        mac: mac_with::<HmacSha384>,
        mac_len: 48,
        dh: &dh::P256,
        aead_overhead: ChaCha20Poly1305::AUTH_TAG_SIZE,
        aead_nonce_len: ChaCha20Poly1305::IV_SIZE,
        aead_key_len: ChaCha20Poly1305::KEYSIZE,
        aead_seal: chacha20_poly1305_seal,
        aead_open: chacha20_poly1305_open,
        cookie_nonce_len: ChaCha20Poly1305::IV_SIZE,
        cookie_seal: aes_gcm_cookie_seal,
        cookie_open: aes_gcm_cookie_open,
    })
});

/// Stock WireGuard's suite as far as its GEOMETRY goes, for tests only.
///
/// Its hash, both MACs and its AEAD are the real ones, so the message lengths
/// it reports are the real ones. What it does not yet have is a key exchange:
/// `Suite` has no slot for one, and X25519 is the remaining structural change
/// in WOLFGUARD-AGILITY-6ytx.49.8. So this cannot run a handshake, and it is
/// not in `all()`, which is what `served` means here.
///
/// It is still worth having now. The lengths it reports, 148 and 92, were
/// MEASURED on the wire between the in-tree kernel wireguard module and
/// upstream wireguard-go in 6ytx.49.1, so asserting them pins this tree's
/// geometry against two implementations that are not ours, and it pins the one
/// change this bead has already made: that the MAC width comes from the suite
/// rather than from the hash.
#[cfg(any(test, feature = "stock-interop"))]
pub static STOCK: LazyLock<Suite> = LazyLock::new(|| {
    Suite::new(Spec {
        name: STOCK_NAME,
        identifier: STOCK_IDENTIFIER,
        hash2: hash2_with::<Blake2s256>,
        /* The two MAC roles diverge here, and only here. Stock derives keys
         * with HMAC-BLAKE2s and fills mac1 and mac2 with keyed BLAKE2s
         * truncated to 128 bits, which is not an HMAC at all. */
        hmac: blake2s_hmac,
        mac: blake2s_keyed_mac,
        mac_len: STOCK_MAC_LEN,
        dh: &dh::X25519,
        aead_overhead: ChaCha20Poly1305::AUTH_TAG_SIZE,
        aead_nonce_len: ChaCha20Poly1305::IV_SIZE,
        aead_key_len: ChaCha20Poly1305::KEYSIZE,
        aead_seal: chacha20_poly1305_seal,
        aead_open: chacha20_poly1305_open,
        /* XChaCha20 at 24 bytes for the cookie reply, where the handshake
         * AEAD is ChaCha20 at 12. The one suite where the two differ, and the
         * reason a stock reply is 64 bytes. */
        cookie_nonce_len: XChaCha20Poly1305::IV_SIZE,
        cookie_seal: xchacha20_poly1305_cookie_seal,
        cookie_open: xchacha20_poly1305_cookie_open,
    })
});

/// The suites this build can resolve.
///
/// A build that does not list a suite cannot speak it, which is the property
/// that lets a FIPS build ship without non-approved algorithms rather than
/// merely declining to use them.
#[cfg(not(any(test, feature = "stock-interop")))]
pub fn all() -> [&'static Suite; 2] {
    [&LEGACY, &SHA384]
}

/// The served set with stock WireGuard's suite in it.
///
/// Behind a feature for the reason the module header gives: a build that does
/// not list a suite cannot speak it, and that is what lets a FIPS build ship
/// without non-approved algorithms rather than merely declining to use them.
/// None of X25519, BLAKE2s or ChaCha20-Poly1305 is approved, so they belong in
/// a separate artifact. This mirrors the Go tree's `stockinterop` build tag,
/// chosen by Mark on 2026-11-30: two builds, not one that contains everything.
#[cfg(any(test, feature = "stock-interop"))]
pub fn all() -> [&'static Suite; 3] {
    [&LEGACY, &SHA384, &STOCK]
}

/// The longest cookie reply any suite here frames, for stack buffers.
///
/// 4 + 4 + a 24 byte XChaCha nonce + a 48 byte SHA-384 cookie + a 16 byte tag.
/// No single suite reaches it: stock has the long nonce and the short cookie,
/// SHA-384 the reverse. It is a bound, not a length, and a length handed to a
/// cryptographic call comes from the suite.
pub const MAX_COOKIE_REPLY_LEN: usize = 4 + 4 + 24 + MAX_HASH_LEN + 16;

/// Does any served suite frame a cookie reply of this length?
///
/// A pre-authentication plausibility gate, nothing more. A cookie reply used to
/// be one length for every suite and is now the suite's, so the parser cannot
/// check it exactly: the reply is routed by the receiver index it carries, and
/// the suite is not known until the peer is. The exact check happens there.
pub fn any_cookie_reply_len(len: usize) -> bool {
    all().iter().any(|s| s.cookie_reply_len() == len)
}

/// Resolves a handshake name to a suite.
pub fn by_name(name: &[u8]) -> Option<&'static Suite> {
    all().iter().copied().find(|s| s.name() == name)
}

/// The lead byte of every dynamic handshake name.
pub const NAME_LEAD: u8 = b':';

/// Caps an encoded name. Must equal `handshakename.MaxLen` in the Go tree and
/// `WG_NAME_MAX_LEN` in the kernel.
pub const NAME_MAX_LEN: usize = 96;

/// The shortest syntactically possible name, a lead and three single-character
/// fields: `:a:b:c`.
pub const NAME_MIN_LEN: usize = 6;

const NAME_FIELDS: usize = 3;

/// Checks a dynamic name against the grammar.
///
/// The grammar is deliberately hostile because a name is read before anything
/// in the packet is authenticated: mac1 is keyed on the responder's static
/// public key, which is not secret from anyone meaning to talk to it. Must
/// accept exactly what `handshakename.Parse` and `wg_wire_name_valid` accept.
///
/// Validating is not authorising: a well-formed name may still be one this
/// build does not serve, which [`by_wire_name`] decides.
pub fn name_valid(name: &[u8]) -> bool {
    if name.len() > NAME_MAX_LEN || name.len() < NAME_MIN_LEN {
        return false;
    }
    if name[0] != NAME_LEAD {
        return false;
    }

    let permitted = |b: u8| {
        b.is_ascii_uppercase()
            || b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'+'
    };

    let mut fields = 0usize;
    let mut field_len = 0usize;
    for &b in &name[1..] {
        if b == NAME_LEAD {
            if field_len == 0 {
                return false;
            }
            fields += 1;
            if fields > NAME_FIELDS {
                return false;
            }
            field_len = 0;
            continue;
        }
        if !permitted(b) {
            return false;
        }
        field_len += 1;
    }
    field_len != 0 && fields + 1 == NAME_FIELDS
}

/// Splits a received initiation into the message its suite framed and the name
/// appended after it.
///
/// The length is the packet's FINAL byte rather than a fixed offset from the
/// start, because that offset is a property of the suite the name is there to
/// identify: reading it from the front would mean needing the answer to find
/// the question.
pub fn split_name_tail(src: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len_byte, rest) = src.split_last()?;
    let n = len_byte as usize;
    if n < NAME_MIN_LEN || n > NAME_MAX_LEN || rest.len() < n + 1 {
        return None;
    }
    let (body, name) = rest.split_at(rest.len() - n);
    if !name_valid(name) {
        return None;
    }
    Some((body, name))
}

/// Resolves an initiation's suite from the exact name bytes it carried.
///
/// The match is byte-exact, and a suite's precomputed initial chaining key is
/// the hash of exactly those bytes, so a hit here means what seeds the
/// handshake is what the peer sent rather than a re-rendering of it.
pub fn by_wire_name(name: &[u8]) -> Option<&'static Suite> {
    all()
        .iter()
        .copied()
        .find(|s| s.carries_wire_name() && s.name() == name)
}

/// Resolves a NAMELESS initiation by its length.
///
/// Only the two frozen constructions reach this. Every suite added from here
/// on carries a name, so this comparison cannot grow back into the routing
/// table it replaced; [`check_no_length_collisions`] keeps that closed.
pub fn nameless_by_initiation_len(len: usize) -> Option<&'static Suite> {
    all()
        .iter()
        .copied()
        .find(|s| !s.carries_wire_name() && s.initiation_len() == len)
}

/// Reports whether the served suites leave the NAMELESS path ambiguous.
///
/// Two named suites of equal length are fine and are no longer a collision: an
/// initiation carries its suite's name, so identical framing is not ambiguous.
/// What must hold is that nothing makes the nameless path ambiguous, because
/// those suites are told apart by length alone:
///
/// - two nameless suites may not share an initiation length, and
/// - a named suite's framed length, its name and length byte included, may not
///   land on a nameless suite's initiation length, or it would arrive looking
///   nameless and fail to authenticate.
pub fn check_no_length_collisions() -> Result<(), WireGuardError> {
    let suites = all();
    for (i, a) in suites.iter().enumerate() {
        for b in suites.iter().skip(i + 1) {
            if !a.carries_wire_name()
                && !b.carries_wire_name()
                && a.initiation_len() == b.initiation_len()
            {
                return Err(WireGuardError::InvalidPacket);
            }
        }
    }
    for a in suites.iter() {
        if !a.carries_wire_name() {
            continue;
        }
        for b in suites.iter() {
            if !b.carries_wire_name() && a.framed_initiation_len() == b.initiation_len() {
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

    /// An initiation is resolved by the name it carries; only the frozen pair
    /// is resolved by length, and only because that set is closed.
    #[test]
    fn initiations_resolve_by_name_and_the_frozen_pair_by_length() {
        check_no_length_collisions().expect("the served suites leave the nameless path ambiguous");

        assert!(!LEGACY.carries_wire_name(), "the deployed suite must stay nameless");
        assert!(SHA384.carries_wire_name(), "a dynamic name must lead with a colon");

        // The nameless path takes the deployed suite and nothing else.
        assert_eq!(
            nameless_by_initiation_len(246).map(|s| s.name()),
            Some(LEGACY_NAME),
            "a 246 byte nameless initiation did not resolve to the deployed suite"
        );
        assert_eq!(nameless_by_initiation_len(247).map(|s| s.name()), None);
        assert_eq!(
            nameless_by_initiation_len(278).map(|s| s.name()),
            None,
            "a named suite's bare length resolved on the nameless path"
        );

        // The named path takes the exact bytes, and nothing near them.
        assert_eq!(by_wire_name(SHA384_NAME).map(|s| s.name()), Some(SHA384_NAME));
        assert_eq!(by_wire_name(LEGACY_NAME).map(|s| s.name()), None);
        assert_eq!(
            by_wire_name(&SHA384_NAME[..SHA384_NAME.len() - 1]).map(|s| s.name()),
            None,
            "a truncated name resolved"
        );

        // The framed length is what actually arrives.
        assert_eq!(LEGACY.framed_initiation_len(), 246);
        assert_eq!(SHA384.framed_initiation_len(), 278 + SHA384_NAME.len() + 1);
    }

    /// The tail a sender writes is the tail a receiver reads back.
    #[test]
    fn the_name_tail_round_trips() {
        let mut buf = vec![0xa5u8; SHA384.framed_initiation_len()];
        let body_len = SHA384.initiation_len();
        buf[body_len..body_len + SHA384_NAME.len()].copy_from_slice(SHA384_NAME);
        let last = buf.len() - 1;
        buf[last] = SHA384_NAME.len() as u8;

        let (body, name) = split_name_tail(&buf).expect("a well-formed tail did not split");
        assert_eq!(body.len(), body_len);
        assert_eq!(name, SHA384_NAME);

        // Malformed tails must fail rather than read past, since this runs
        // before anything is authenticated.
        let mut zero = buf.clone();
        *zero.last_mut().unwrap() = 0;
        assert!(split_name_tail(&zero).is_none(), "a zero-length tail split");

        let mut over = buf.clone();
        *over.last_mut().unwrap() = (NAME_MAX_LEN + 1) as u8;
        assert!(split_name_tail(&over).is_none(), "an over-long tail split");

        assert!(
            split_name_tail(&buf[..SHA384_NAME.len()]).is_none(),
            "a tail claiming the whole packet split"
        );
        assert!(split_name_tail(&[]).is_none(), "an empty packet split");
    }

    /// The grammar runs on an unauthenticated path, so pin it rather than
    /// sample it. Must agree with handshakename.Parse and wg_wire_name_valid.
    #[test]
    fn the_name_grammar_matches_the_other_implementations() {
        for good in [
            &b":P-256:HKDF-SHA-256:AEAD_AES_256_GCM"[..],
            &b":P-256:HKDF-SHA-384:AEAD_AES_256_GCM"[..],
            &b":X25519+ML-KEM-768:HKDF-SHA-384:AEAD_AES_256_GCM"[..],
            &b":a:b:c"[..],
        ] {
            assert!(name_valid(good), "the grammar rejected {:?}", good);
        }
        for bad in [
            &b"Noise_IKpsk2_SECP256R1_AesGcm_SHA256"[..], // no lead
            &b":P-256:HKDF-SHA-256"[..],                  // two fields
            &b":P-256:HKDF:SHA:256"[..],                  // four fields
            &b":P-256::AEAD_AES_256_GCM"[..],             // empty field
            &b":P-256:HKDF-SHA-256:"[..],                 // empty last
            &b":a:b"[..],                                 // too short
            &b":P 256:HKDF-SHA-256:AEAD_AES_256_GCM"[..], // space
            &b":P-256:HKDF-SHA-256:AEAD/AES"[..],         // slash
        ] {
            assert!(!name_valid(bad), "the grammar accepted {:?}", bad);
        }

        // Every byte, in a field, rather than a handful of samples.
        for b in 0u16..256 {
            let b = b as u8;
            let want = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+');
            let probe = [b':', b'a', b':', b'b', b':', b'c', b];
            assert_eq!(
                name_valid(&probe),
                want,
                "byte {:#02x} in a field",
                b
            );
        }

        // Exactly the cap, and one over it.
        let mut big = vec![b'a'; NAME_MAX_LEN + 1];
        big[0] = b':';
        big[2] = b':';
        big[4] = b':';
        assert!(name_valid(&big[..NAME_MAX_LEN]), "a name of exactly the cap was rejected");
        assert!(!name_valid(&big), "a name one byte over the cap was accepted");
    }

    /// The cookie reply's length is the suite's, and these are the other
    /// implementations' numbers.
    ///
    /// 72 is what the kernel static_asserts and what this tree's own constant
    /// used to be for EVERY suite. 88 is what the kernel frames for SHA-384.
    /// 64 is stock WireGuard's, and it falls out of the rule rather than being
    /// configured: a cookie is a MAC output, so its length is the MAC's, and
    /// stock's MAC is 16.
    #[test]
    fn the_cookie_reply_length_follows_the_suite() {
        for (what, s, want) in [
            ("legacy", &*LEGACY, 72),
            ("sha384", &*SHA384, 88),
            ("stock", &*STOCK, 64),
        ] {
            assert_eq!(s.cookie_reply_len(), want, "{what} cookie reply");
            assert_eq!(s.cookie_len(), s.mac_len, "{what} cookie is a mac output");
        }

        /* A single constant cannot serve three lengths, which is what it was
         * doing. */
        assert_ne!(LEGACY.cookie_reply_len(), STOCK.cookie_reply_len());
        assert_ne!(LEGACY.cookie_reply_len(), SHA384.cookie_reply_len());

        /* And the gate the parser uses accepts exactly those three. */
        for s in all() {
            assert!(any_cookie_reply_len(s.cookie_reply_len()));
        }
        assert!(!any_cookie_reply_len(1), "an absurd length was accepted");
        assert!(
            !any_cookie_reply_len(LEGACY.cookie_reply_len() + 1),
            "a length no suite frames was accepted"
        );
    }

    /// Stock's cookie AEAD is a different construction from its handshake
    /// AEAD, and the sealed cookie round trips under it.
    ///
    /// XChaCha20 at a 24 byte nonce against ChaCha20 at 12. Sealing a stock
    /// cookie with the handshake AEAD would frame a 52 byte reply and still
    /// round trip against itself, which is why the nonce length is asserted
    /// rather than only the round trip.
    #[test]
    fn a_cookie_round_trips_under_each_suites_cookie_aead() {
        for s in all() {
            let key = vec![0x5Au8; s.aead_key_len];
            let nonce = vec![0xA5u8; s.cookie_nonce_len];
            let cookie = vec![0x33u8; s.cookie_len()];
            let aad = b"the mac1 this reply answers";

            let mut sealed = vec![0u8; s.cookie_len() + s.aead_overhead];
            s.seal_cookie(&mut sealed, &key, &nonce, &cookie, aad)
                .expect("sealing a cookie");

            let mut opened = vec![0u8; s.cookie_len()];
            s.open_cookie(&mut opened, &key, &nonce, &sealed, aad)
                .expect("opening a cookie");
            assert_eq!(opened, cookie, "{:?} did not round trip", s);

            /* A tampered tag must be refused, or the round trip above would
             * pass against something that ignored the tag. */
            let mut bad = sealed.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(
                s.open_cookie(&mut opened, &key, &nonce, &bad, aad).is_err(),
                "{:?} opened a cookie with a flipped tag bit",
                s
            );
            assert!(
                s.open_cookie(&mut opened, &key, &nonce, &sealed, b"other").is_err(),
                "{:?} opened a cookie under the wrong additional data",
                s
            );
        }

        /* The one suite where the cookie aead is not the handshake aead. */
        assert_eq!(STOCK.aead_nonce_len, 12, "stock's handshake aead takes 12");
        assert_eq!(STOCK.cookie_nonce_len, 24, "stock's cookie aead takes 24");
        assert_eq!(LEGACY.aead_nonce_len, LEGACY.cookie_nonce_len);
    }

    /// Stock WireGuard's message lengths, from this tree's own geometry.
    ///
    /// 148 and 92 are not arithmetic repeated back here. They were measured on
    /// the wire in 6ytx.49.1, between the in-tree kernel wireguard module and
    /// upstream wireguard-go, neither of which is ours. 64 is the cookie reply
    /// stock frames, and is NOT asserted yet: this tree still hardcodes a 72
    /// byte reply with a 16 byte nonce in mod.rs, which is the next change in
    /// this bead.
    #[test]
    fn stock_geometry_matches_stock_wireguard() {
        let s = &*STOCK;
        assert_eq!(s.initiation_len(), 148, "stock frames a 148 byte initiation");
        assert_eq!(s.response_len(), 92, "stock frames a 92 byte response");

        /* The two quantities that make those come out, and the reason the
         * first attempt at this gave 180 and 124: BLAKE2s-256 hashes to 32 and
         * stock's MAC fields are 16. */
        assert_eq!(s.hash_len, 32);
        assert_eq!(s.mac_len, 16);
        assert_ne!(
            s.hash_len, s.mac_len,
            "this suite exists to exercise a mac narrower than the hash"
        );

        /* Nameless, being one of the two frozen constructions. A name tail
         * would add 38 bytes and no stock peer would recognise the result. */
        assert!(!s.carries_wire_name());
        assert_eq!(s.framed_initiation_len(), 148);
    }

    /// The two MAC roles must be different primitives, not one truncated.
    ///
    /// This is the mistake the split exists to prevent. Both are keyed MACs
    /// over the same hash, both produce plausible bytes, and one standing in
    /// for the other fails only as a peer rejecting mac1, which is
    /// indistinguishable from a wrong key. Truncating the HMAC to 16 bytes is
    /// the specific wrong thing a reasonable implementation would do.
    #[test]
    fn stock_separates_the_kdf_hmac_from_the_field_mac() {
        let s = &*STOCK;
        let key = [7u8; 32];
        let msg = b"the message both roles are computed over";

        let field = s.mac(&key, msg);
        let kdf = s.hmac(&key, msg);

        assert_eq!(field.len(), 16, "the field mac fills a 16 byte field");
        assert_eq!(kdf.len(), 32, "the kdf hmac is a whole BLAKE2s digest");
        assert_ne!(
            field.as_slice(),
            &kdf.as_slice()[..16],
            "keyed BLAKE2s-128 equals the HMAC truncated, so one could stand in for the other"
        );
    }

    /// A suite's identifier reaches its opening transcript, and only its hash.
    ///
    /// Stock's identifier is part of its construction. Getting it wrong frames
    /// every message at exactly the right length and completes no handshake,
    /// which is the least legible failure available.
    #[test]
    fn the_identifier_is_per_suite() {
        let stock = &*STOCK;

        /* The same primitives under this deployment's identifier instead. */
        let wolf = Suite::new(Spec {
            name: STOCK_NAME,
            identifier: IDENTIFIER,
            hash2: hash2_with::<Blake2s256>,
            hmac: blake2s_hmac,
            mac: blake2s_keyed_mac,
            mac_len: STOCK_MAC_LEN,
            dh: &dh::X25519,
            aead_overhead: ChaCha20Poly1305::AUTH_TAG_SIZE,
            aead_nonce_len: ChaCha20Poly1305::IV_SIZE,
            aead_key_len: ChaCha20Poly1305::KEYSIZE,
            aead_seal: chacha20_poly1305_seal,
            aead_open: chacha20_poly1305_open,
            cookie_nonce_len: XChaCha20Poly1305::IV_SIZE,
            cookie_seal: xchacha20_poly1305_cookie_seal,
            cookie_open: xchacha20_poly1305_cookie_open,
        });

        assert_ne!(
            stock.initial_hash.as_slice(),
            wolf.initial_hash.as_slice(),
            "the identifier does not reach the opening hash"
        );
        assert_eq!(
            stock.initial_chain_key.as_slice(),
            wolf.initial_chain_key.as_slice(),
            "the chain key is H(name) and must carry no identifier"
        );
    }

    /// The MAC fields have to land where the suite says, measured forwards.
    ///
    /// Against mac_len, not hash_len. They are equal in every suite shipped so
    /// far, which is exactly why the distinction has to be asserted rather than
    /// left to coincide: stock WireGuard hashes to 32 and MACs to 16, and a
    /// geometry taken from the hash frames a 180 byte initiation where stock
    /// frames 148.
    #[test]
    fn mac_offsets_follow_the_suite() {
        for s in all() {
            let len = s.initiation_len();
            assert_eq!(s.mac2_offset(len) - s.mac1_offset(len), s.mac_len);
            assert_eq!(len - s.mac2_offset(len), s.mac_len);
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

    /* The AEAD vectors below are the oracle for the two ciphers, and they are
     * not this code's output. They were computed once with pyca/cryptography
     * 41.0.7, which has no wolfSSL in it, over the nonce layout the data path
     * actually builds: a nonce of the AEAD's own length, zero except for the
     * counter at offset 4, little endian. A seal that reproduces them is
     * running the cipher its suite names, under the nonce this protocol
     * specifies, rather than some other cipher that also returns 44 bytes. */

    /// Key for the AEAD vectors. Both ciphers take 256 bits.
    const KAT_KEY: [u8; 32] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
        0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D,
        0x5E, 0x5F,
    ];

    /// Plaintext for the AEAD vectors, 28 bytes, so the sealed output is 44.
    const KAT_PLAINTEXT: &[u8] = b"wolfGuard runtime multisuite";

    /// A counter with every one of its eight bytes distinct, so a vector fails
    /// if the counter is placed at the wrong offset or in the wrong byte order.
    const KAT_COUNTER: u64 = 0x0123_4567_89AB_CDEF;

    /// ChaCha20-Poly1305 over `KAT_PLAINTEXT` with no additional data, which is
    /// the data path's shape.
    const KAT_CHACHA_NO_AAD: [u8; 44] = [
        0xC8, 0xBB, 0x34, 0x31, 0x2E, 0x82, 0xF9, 0x1A, 0xA4, 0xEC, 0x9B, 0x79, 0x12, 0x36, 0xB7,
        0xBD, 0xFD, 0xD8, 0x1C, 0xCF, 0x38, 0x87, 0x9A, 0x75, 0x2A, 0xB2, 0xEB, 0xA8, 0x56, 0x5A,
        0x87, 0x57, 0xEA, 0x29, 0x85, 0x1F, 0x76, 0xE6, 0xFB, 0x1E, 0xF0, 0x75, 0x44, 0xFB,
    ];

    /// ChaCha20-Poly1305 at counter zero with 48 bytes of additional data,
    /// which is the handshake's shape: the transcript hash is the aad, and
    /// under SHA-384 it is 48 bytes wide.
    const KAT_CHACHA_WITH_AAD: [u8; 44] = [
        0xF1, 0x71, 0x5A, 0xE4, 0xA3, 0x24, 0xC6, 0x3C, 0xB1, 0x3D, 0x66, 0x20, 0x9B, 0x2B, 0x93,
        0x07, 0x8F, 0x67, 0x7D, 0x92, 0x79, 0x56, 0xDE, 0x95, 0x03, 0x71, 0xBF, 0xED, 0xE0, 0x46,
        0x87, 0x74, 0x77, 0x6C, 0x0C, 0x13, 0x87, 0x65, 0xEF, 0x6B, 0xC9, 0x8E, 0xAF, 0x9D,
    ];

    /// AES-256-GCM over the same plaintext and counter with the same key, under
    /// the 16 byte nonce deployed wolfGuard uses. This is the control: it pins
    /// the deployed data format, and it is what the ChaCha vector has to differ
    /// from for the dispatch to mean anything.
    const KAT_AES_GCM_NO_AAD: [u8; 44] = [
        0x28, 0xF9, 0x96, 0xF6, 0x64, 0xB8, 0xD9, 0x2F, 0x6D, 0x68, 0x6B, 0xBE, 0x4E, 0x6B, 0x82,
        0xB2, 0x34, 0xE9, 0xE0, 0xAD, 0xC2, 0x85, 0x3B, 0xB9, 0x6A, 0x16, 0xD1, 0x7E, 0xC7, 0xAD,
        0x6B, 0xB2, 0x6F, 0x63, 0x6B, 0xED, 0xE8, 0xE9, 0x36, 0x19, 0xCA, 0xAC, 0xBE, 0x34,
    ];

    /// The 48 bytes of additional data `KAT_CHACHA_WITH_AAD` was computed over.
    fn kat_aad() -> Vec<u8> {
        (0x80u8..0xB0).collect()
    }

    /// The suite's ChaCha20-Poly1305 has to agree with an implementation that
    /// shares no code with it, or the suite is running some other cipher.
    #[test]
    fn the_chacha_aead_matches_an_external_vector() {
        let mut sealed = [0u8; 44];
        CHACHA20.seal(&mut sealed, &KAT_KEY, KAT_COUNTER, KAT_PLAINTEXT, &[]);
        assert_eq!(
            sealed, KAT_CHACHA_NO_AAD,
            "the suite's chacha20-poly1305 disagrees with the external vector"
        );

        let aad = kat_aad();
        assert_eq!(aad.len(), 48, "the handshake aad is a SHA-384 transcript");
        let mut sealed = [0u8; 44];
        CHACHA20.seal(&mut sealed, &KAT_KEY, 0, KAT_PLAINTEXT, &aad);
        assert_eq!(
            sealed, KAT_CHACHA_WITH_AAD,
            "the suite's chacha20-poly1305 disagrees over additional data"
        );

        let mut opened = [0u8; 28];
        CHACHA20
            .open(&mut opened, &KAT_KEY, 0, &KAT_CHACHA_WITH_AAD, &aad)
            .expect("the suite could not open its own sealed vector");
        assert_eq!(&opened[..], KAT_PLAINTEXT);
    }

    /// The deployed AEAD against the same oracle, which is what makes the
    /// comparison above a comparison rather than one measurement.
    #[test]
    fn the_deployed_aead_matches_an_external_vector() {
        let mut sealed = [0u8; 44];
        LEGACY.seal(&mut sealed, &KAT_KEY, KAT_COUNTER, KAT_PLAINTEXT, &[]);
        assert_eq!(
            sealed, KAT_AES_GCM_NO_AAD,
            "the deployed suite's aes-256-gcm disagrees with the external vector"
        );
        assert_ne!(
            KAT_AES_GCM_NO_AAD, KAT_CHACHA_NO_AAD,
            "the two vectors are equal, so neither proves which cipher ran"
        );
    }

    /// Opening has to fail when the counter moves, or the nonce is decoration
    /// and the counter is not reaching the cipher.
    #[test]
    fn the_chacha_aead_rejects_a_moved_counter() {
        let mut opened = [0u8; 28];
        assert!(
            CHACHA20
                .open(
                    &mut opened,
                    &KAT_KEY,
                    KAT_COUNTER + 1,
                    &KAT_CHACHA_NO_AAD,
                    &[]
                )
                .is_err(),
            "a sealed message opened under the wrong counter"
        );
        assert!(
            CHACHA20
                .open(&mut opened, &KAT_KEY, KAT_COUNTER, &KAT_CHACHA_NO_AAD, &[])
                .is_ok(),
            "the same message did not open under the right counter either, so the test above proves nothing"
        );
    }

    /// The nonce length is the whole difference between these two suites, which
    /// is why it is a suite property.
    #[test]
    fn the_aeads_differ_in_nonce_length_alone() {
        assert_eq!(LEGACY.aead_nonce_len, 16);
        assert_eq!(SHA384.aead_nonce_len, 16);
        assert_eq!(CHACHA20.aead_nonce_len, 12);
        assert!(
            CHACHA20.aead_nonce_len <= MAX_AEAD_NONCE_LEN,
            "a nonce longer than the buffer the data path builds"
        );
        /* Same key, same tag, same hash: a suite that behaves differently from
         * SHA384 is differing in its AEAD and in nothing else. */
        assert_eq!(CHACHA20.aead_key_len, SHA384.aead_key_len);
        assert_eq!(CHACHA20.aead_overhead, SHA384.aead_overhead);
        assert_eq!(CHACHA20.hash_len, SHA384.hash_len);
        assert_eq!(
            CHACHA20.initial_hash.as_slice(),
            SHA384.hash(SHA384.hash(CHACHA20_NAME, &[]).as_slice(), IDENTIFIER)
                .as_slice(),
            "the opening transcript does not follow from this suite's own name"
        );
        assert_ne!(
            CHACHA20.initial_chain_key.as_slice(),
            SHA384.initial_chain_key.as_slice(),
            "two suites with different names share an opening state"
        );
    }

    /// Why this suite is not served: length routing could not tell it from the
    /// SHA-384 suite that is.
    ///
    /// This is the cost of routing on length, stated as an assertion rather
    /// than a caveat. A third served suite needs a third message length, and
    /// with the public key and the tag fixed by P-256 and by every candidate
    /// AEAD's 16 byte tag, the hash is the only term left to vary.
    #[test]
    fn the_chacha_suite_could_not_join_the_served_set() {
        assert_eq!(CHACHA20.initiation_len(), SHA384.initiation_len());
        assert_eq!(CHACHA20.response_len(), SHA384.response_len());
        assert!(
            by_name(CHACHA20_NAME).is_none(),
            "a suite this build does not serve resolved by name"
        );
        assert!(
            all().iter().all(|s| s.name() != CHACHA20_NAME),
            "a non-approved algorithm reached the served set"
        );
    }

    /* The vector below is published rather than computed: RFC 8439 section
     * 2.8.2. It is the anchor under everything above. The vectors above were
     * computed with pyca/cryptography, so they establish that wolfCrypt and
     * pyca agree; this one establishes that what the two agree on is the
     * algorithm the RFC defines, which no amount of agreement between two
     * implementations can show on its own.
     *
     * It is checked against the primitive rather than through `Suite::seal`,
     * and that is the whole reason it lives apart from the suite's own vectors:
     * the RFC nonce begins 07 00 00 00, while this protocol's nonce is zero
     * except for a counter at offset 4, so no counter this suite can be given
     * produces it. What is under test is the cipher the suite dispatches to,
     * driven by the RFC's own inputs.
     *
     * These bytes were transcribed into this tree by upstream boringtun, which
     * used ChaCha20-Poly1305 as its only AEAD. They sat behind #[ignore] from
     * the point wolfGuard moved to AES-GCM, because they were being fed to a
     * cipher they do not describe. They are reinstated unchanged, against the
     * cipher they do describe, and confirmed against pyca/cryptography on the
     * RFC's stated inputs before being reinstated. */

    /// The RFC's key.
    const RFC_8439_KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E,
        0x8F, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D,
        0x9E, 0x9F,
    ];

    /// The RFC's additional authenticated data.
    const RFC_8439_AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    ];

    /// The RFC's nonce, which this protocol's counter-derived nonce cannot
    /// reproduce: it begins 07 00 00 00 where ours begins with four zeros.
    const RFC_8439_NONCE: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];

    /// The RFC's plaintext, 114 bytes, which spans two ChaCha20 blocks and so
    /// catches a keystream counter that fails to advance past the first.
    const RFC_8439_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    /// The RFC's ciphertext.
    const RFC_8439_CIPHERTEXT: [u8; 114] = [
        0xD3, 0x1A, 0x8D, 0x34, 0x64, 0x8E, 0x60, 0xDB, 0x7B, 0x86, 0xAF, 0xBC, 0x53, 0xEF, 0x7E,
        0xC2, 0xA4, 0xAD, 0xED, 0x51, 0x29, 0x6E, 0x08, 0xFE, 0xA9, 0xE2, 0xB5, 0xA7, 0x36, 0xEE,
        0x62, 0xD6, 0x3D, 0xBE, 0xA4, 0x5E, 0x8C, 0xA9, 0x67, 0x12, 0x82, 0xFA, 0xFB, 0x69, 0xDA,
        0x92, 0x72, 0x8B, 0x1A, 0x71, 0xDE, 0x0A, 0x9E, 0x06, 0x0B, 0x29, 0x05, 0xD6, 0xA5, 0xB6,
        0x7E, 0xCD, 0x3B, 0x36, 0x92, 0xDD, 0xBD, 0x7F, 0x2D, 0x77, 0x8B, 0x8C, 0x98, 0x03, 0xAE,
        0xE3, 0x28, 0x09, 0x1B, 0x58, 0xFA, 0xB3, 0x24, 0xE4, 0xFA, 0xD6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8B, 0x48, 0x31, 0xD7, 0xBC, 0x3F, 0xF4, 0xDE, 0xF0, 0x8E, 0x4B, 0x7A, 0x9D, 0xE5,
        0x76, 0xD2, 0x65, 0x86, 0xCE, 0xC6, 0x4B, 0x61, 0x16,
    ];

    /// The RFC's Poly1305 tag.
    const RFC_8439_TAG: [u8; 16] = [
        0x1A, 0xE1, 0x0B, 0x59, 0x4F, 0x09, 0xE2, 0x6A, 0x7E, 0x90, 0x2E, 0xCB, 0xD0, 0x60, 0x06,
        0x91,
    ];

    /// The cipher the ChaCha20-Poly1305 suite dispatches to has to be the one
    /// RFC 8439 defines, byte for byte, on the RFC's own inputs.
    #[test]
    fn the_chacha_primitive_matches_rfc_8439() {
        let mut ciphertext = [0u8; 114];
        let mut tag = [0u8; 16];
        ChaCha20Poly1305::encrypt(
            &RFC_8439_KEY,
            &RFC_8439_NONCE,
            &RFC_8439_AAD,
            RFC_8439_PLAINTEXT,
            &mut ciphertext,
            &mut tag,
        )
        .expect("the rfc 8439 inputs are valid lengths");
        assert_eq!(
            ciphertext, RFC_8439_CIPHERTEXT,
            "the ciphertext does not match rfc 8439 section 2.8.2"
        );
        assert_eq!(tag, RFC_8439_TAG, "the tag does not match rfc 8439 section 2.8.2");

        let mut plaintext = [0u8; 114];
        ChaCha20Poly1305::decrypt(
            &RFC_8439_KEY,
            &RFC_8439_NONCE,
            &RFC_8439_AAD,
            &RFC_8439_CIPHERTEXT,
            &RFC_8439_TAG,
            &mut plaintext,
        )
        .expect("the rfc 8439 ciphertext does not open");
        assert_eq!(&plaintext[..], RFC_8439_PLAINTEXT);

        /* The additional data is authenticated, not decoration: one changed
         * byte of it has to break the tag. */
        let mut altered = RFC_8439_AAD;
        altered[0] ^= 1;
        let mut plaintext = [0u8; 114];
        assert!(
            ChaCha20Poly1305::decrypt(
                &RFC_8439_KEY,
                &RFC_8439_NONCE,
                &altered,
                &RFC_8439_CIPHERTEXT,
                &RFC_8439_TAG,
                &mut plaintext,
            )
            .is_err(),
            "the tag verified over additional data the sender did not authenticate"
        );
    }
}
