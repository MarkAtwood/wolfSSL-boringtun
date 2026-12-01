// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::{HandshakeInit, HandshakeResponse, PacketCookieReply};
use crate::noise::errors::WireGuardError;
use crate::noise::publickey::{PublicKey, MAX_PUBLIC_KEY_LEN};
use crate::noise::session::Session;
use crate::noise::suite::{self, Digest, Suite, MAX_HASH_LEN};
#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
use digest::{FixedOutput, KeyInit};
use std::convert::TryInto;
use std::time::{Duration, SystemTime};
use wolfssl_wolfcrypt::hmac_mac::HmacSha256;

#[cfg(feature = "mock-instant")]
use mock_instant::Instant;

pub(crate) const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8; 8] = b"cookie--";
pub(crate) const PRIVATE_KEY_LEN: usize = 32;
pub(crate) const PUBLIC_KEY_LEN: usize = 65;
pub(crate) const TIMESTAMP_LEN: usize = 12;
pub(crate) const SHARED_SECRET_KEY_LEN: usize = 32;

/// The AEAD key the key-derivation output yields for this suite.
///
/// The derivation produces a full hash output, which is longer than the AEAD
/// key for any suite whose hash is wider than the key. Taking the leading bytes
/// is exactly what HKDF-Expand produces for that output length, not a
/// truncation invented here: driving AES-256 with a 48 byte key is simply
/// refused by the cipher.
fn aead_key<'k>(suite: &Suite, derived: &'k [u8]) -> &'k [u8] {
    &derived[..suite.aead_key_len]
}



#[inline]
/// 32-byte MAC using HMAC-SHA256 with two data inputs chained.
///
/// Deliberately not a suite primitive. It computes a device's own cookie from
/// its own secret, a value that never leaves this device and is never derived
/// by a peer, so it has no interoperability requirement and no suite to agree
/// with.
pub(crate) fn hmac_sha256_mac_32_2(key: &[u8], data1: &[u8], data2: &[u8]) -> [u8; 32] {
    let mut hmac = HmacSha256::new_from_slice(key).unwrap();
    digest::Update::update(&mut hmac, data1);
    digest::Update::update(&mut hmac, data2);
    hmac.finalize_fixed().into()
}

/// 16-byte MAC using HMAC-SHA256 (truncated)
pub(crate) fn hmac_sha256_mac_16(key: &[u8], data1: &[u8]) -> [u8; 16] {
    let mut hmac = HmacSha256::new_from_slice(key).unwrap();
    digest::Update::update(&mut hmac, data1);
    let full_mac: [u8; 32] = hmac.finalize_fixed().into();
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&full_mac[..16]);
    hash
}

#[derive(Debug)]
/// This struct represents a 12 byte [Tai64N](https://cr.yp.to/libtai/tai64.html) timestamp
struct Tai64N {
    secs: u64,
    nano: u32,
}

#[derive(Debug)]
/// This struct computes a [Tai64N](https://cr.yp.to/libtai/tai64.html) timestamp from current system time
struct TimeStamper {
    duration_at_start: Duration,
    instant_at_start: Instant,
}

impl TimeStamper {
    /// Create a new TimeStamper
    pub fn new() -> TimeStamper {
        TimeStamper {
            duration_at_start: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap(),
            instant_at_start: Instant::now(),
        }
    }

    /// Take time reading and generate a 12 byte timestamp
    pub fn stamp(&self) -> [u8; 12] {
        const TAI64_BASE: u64 = (1u64 << 62) + 37;
        let mut ext_stamp = [0u8; 12];
        let stamp = Instant::now().duration_since(self.instant_at_start) + self.duration_at_start;
        ext_stamp[0..8].copy_from_slice(&(stamp.as_secs() + TAI64_BASE).to_be_bytes());
        ext_stamp[8..12].copy_from_slice(&stamp.subsec_nanos().to_be_bytes());
        ext_stamp
    }
}

impl Tai64N {
    /// A zeroed out timestamp
    fn zero() -> Tai64N {
        Tai64N { secs: 0, nano: 0 }
    }

    /// Parse a timestamp from a 12 byte u8 slice
    fn parse(buf: &[u8; 12]) -> Result<Tai64N, WireGuardError> {
        if buf.len() < 12 {
            return Err(WireGuardError::InvalidTai64nTimestamp);
        }

        let (sec_bytes, nano_bytes) = buf.split_at(std::mem::size_of::<u64>());
        let secs = u64::from_be_bytes(sec_bytes.try_into().unwrap());
        let nano = u32::from_be_bytes(nano_bytes.try_into().unwrap());

        // WireGuard does not actually expect tai64n timestamp, just monotonically increasing one
        //if secs < (1u64 << 62) || secs >= (1u64 << 63) {
        //    return Err(WireGuardError::InvalidTai64nTimestamp);
        //};
        //if nano >= 1_000_000_000 {
        //   return Err(WireGuardError::InvalidTai64nTimestamp);
        //}

        Ok(Tai64N { secs, nano })
    }

    /// Check if this timestamp represents a time that is chronologically after the time represented
    /// by the other timestamp
    pub fn after(&self, other: &Tai64N) -> bool {
        (self.secs > other.secs) || ((self.secs == other.secs) && (self.nano > other.nano))
    }
}

/// Parameters used by the noise protocol
struct NoiseParams {
    /// Our static public key
    static_public: PublicKey,
    /// Our static private key
    static_private: [u8; PRIVATE_KEY_LEN],
    /// Static public key of the other party
    peer_static_public: PublicKey,
    /// A shared key = DH(static_private, peer_static_public)
    static_shared: [u8; SHARED_SECRET_KEY_LEN],
    /// A pre-computation of HASH("mac1----", peer_static_public) for this peer,
    /// which is a hash output and so is the suite's hash length
    sending_mac1_key: Digest,
    /// An optional preshared key
    preshared_key: Option<[u8; SHARED_SECRET_KEY_LEN]>,
}

impl std::fmt::Debug for NoiseParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseParams")
            .field("static_public", &self.static_public)
            .field("static_private", &"<redacted>")
            .field("peer_static_public", &self.peer_static_public)
            .field("static_shared", &"<redacted>")
            .field("sending_mac1_key", &self.sending_mac1_key.as_slice())
            .field("preshared_key", &self.preshared_key)
            .finish()
    }
}

struct HandshakeInitSentState {
    local_index: u32,
    hash: Digest,
    chaining_key: Digest,
    ephemeral_private: [u8; PRIVATE_KEY_LEN],
    time_sent: Instant,
}

impl std::fmt::Debug for HandshakeInitSentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeInitSentState")
            .field("local_index", &self.local_index)
            .field("hash", &self.hash.as_slice())
            .field("chaining_key", &self.chaining_key.as_slice())
            .field("ephemeral_private", &"<redacted>")
            .field("time_sent", &self.time_sent)
            .finish()
    }
}

#[derive(Debug)]
enum HandshakeState {
    /// No handshake in process
    None,
    /// We initiated the handshake
    InitSent(HandshakeInitSentState),
    /// Handshake initiated by peer
    InitReceived {
        hash: Digest,
        chaining_key: Digest,
        peer_ephemeral_public: PublicKey,
        peer_index: u32,
    },
    /// Handshake was established too long ago (implies no handshake is in progress)
    Expired,
}

pub struct Handshake {
    params: NoiseParams,
    /// The suite this handshake runs under. Every primitive and every field
    /// length below is read off it rather than out of a constant.
    suite: &'static Suite,
    /// Index of the next session
    next_index: u32,
    /// Allow to have two outgoing handshakes in flight, because sometimes we may receive a delayed response to a handshake with bad networks
    previous: HandshakeState,
    /// Current handshake state
    state: HandshakeState,
    cookies: Cookies,
    /// The timestamp of the last handshake we received
    last_handshake_timestamp: Tai64N,
    // TODO: make TimeStamper a singleton
    stamper: TimeStamper,
    pub(super) last_rtt: Option<u32>,
}

#[derive(Default)]
struct Cookies {
    last_mac1: Option<Digest>,
    index: u32,
    /// The cookie last received, which is MAC-sized and so not a fixed 32.
    write_cookie: Option<Digest>,
}

#[derive(Debug)]
pub struct HalfHandshake {
    pub peer_index: u32,
    pub peer_static_public: PublicKey,
}

/// Reads a peer's static public key out of an initiation without knowing which
/// peer sent it.
///
/// The suite is a parameter because the caller resolved it from the message's
/// length before it could know anything else about the packet; there is no peer
/// yet to ask.
pub fn parse_handshake_anon(
    suite: &Suite,
    static_private: &[u8],
    static_public: &[u8],
    packet: &HandshakeInit,
) -> Result<HalfHandshake, WireGuardError> {
    let peer_index = packet.sender_idx;
    // initiator.chaining_key = HASH(CONSTRUCTION)
    let mut chaining_key = suite.initial_chain_key;
    // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
    let mut hash = suite.initial_hash;
    hash = suite.hash(&hash, static_public);
    // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
    let peer_ephemeral_public = PublicKey::from_slice(packet.unencrypted_ephemeral)?;
    // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
    hash = suite.hash(&hash, &peer_ephemeral_public);
    // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
    // initiator.chaining_key = HMAC(temp, 0x1)
    chaining_key = suite.hmac(
        &suite.hmac(&chaining_key, &peer_ephemeral_public),
        &[0x01],
    );
    // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
    let ephemeral_shared = (suite.dh().shared)(static_private, &peer_ephemeral_public)?;
    let temp = suite.hmac(&chaining_key, &ephemeral_shared);
    // initiator.chaining_key = HMAC(temp, 0x1)
    chaining_key = suite.hmac(&temp, &[0x01]);
    // key = HMAC(temp, initiator.chaining_key || 0x2)
    let key = suite.hmac2(&temp, &chaining_key, &[0x02]);

    /* Sized by the maximum and used to the suite's length, which is the rule
     * everywhere key material is held: sizeof is capacity, and a length handed
     * to a cryptographic call comes from the suite. */
    let mut buf = [0u8; MAX_PUBLIC_KEY_LEN];
    let plain = &mut buf[..suite.public_key_len];
    // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
    suite.open(plain, aead_key(suite, &key), 0, packet.encrypted_static, &hash)?;

    Ok(HalfHandshake {
        peer_index,
        peer_static_public: PublicKey::from_slice(plain)?,
    })
}

impl NoiseParams {
    /// New noise params struct from our secret key, peers public key, and optional preshared key
    fn new(
        suite: &Suite,
        static_private: [u8; PRIVATE_KEY_LEN],
        static_public: PublicKey,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; SHARED_SECRET_KEY_LEN]>,
    ) -> Result<NoiseParams, WireGuardError> {
        let static_shared = (suite.dh().shared)(&static_private, &peer_static_public)?;

        let initial_sending_mac_key = suite.hash(LABEL_MAC1, &peer_static_public);

        Ok(NoiseParams {
            static_public,
            static_private,
            peer_static_public,
            static_shared,
            sending_mac1_key: initial_sending_mac_key,
            preshared_key,
        })
    }

    /// Set a new private key
    ///
    /// Takes the suite because the key exchange is the suite's, and returns a
    /// Result because a mismatched pair is now reported rather than asserted.
    /// The assert this replaced would have fired on any device whose local
    /// suite named a curve other than the one hardcoded here.
    fn set_static_private(
        &mut self,
        suite: &Suite,
        static_private: [u8; PRIVATE_KEY_LEN],
        static_public: PublicKey,
    ) -> Result<(), WireGuardError> {
        // Check that the public key indeed matches the private key
        let check_key = (suite.dh().public)(&static_private)?;
        if check_key != static_public {
            return Err(WireGuardError::WrongKey);
        }

        self.static_private = static_private;
        self.static_public = static_public;

        self.static_shared = (suite.dh().shared)(&self.static_private, &self.peer_static_public)?;
        Ok(())
    }
}

impl Handshake {
    pub(crate) fn new(
        suite: &'static Suite,
        static_private: [u8; PRIVATE_KEY_LEN],
        static_public: PublicKey,
        peer_static_public: PublicKey,
        global_idx: u32,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<Handshake, WireGuardError> {
        let params = NoiseParams::new(
            suite,
            static_private,
            static_public,
            peer_static_public,
            preshared_key,
        );

        Ok(Handshake {
            params: params?,
            suite,
            next_index: global_idx,
            previous: HandshakeState::None,
            state: HandshakeState::None,
            last_handshake_timestamp: Tai64N::zero(),
            stamper: TimeStamper::new(),
            cookies: Default::default(),
            last_rtt: None,
        })
    }

    /// The suite this handshake runs under.
    pub(crate) fn suite(&self) -> &'static Suite {
        self.suite
    }

    pub(crate) fn is_in_progress(&self) -> bool {
        !matches!(self.state, HandshakeState::None | HandshakeState::Expired)
    }

    pub(crate) fn timer(&self) -> Option<Instant> {
        match self.state {
            HandshakeState::InitSent(HandshakeInitSentState { time_sent, .. }) => Some(time_sent),
            _ => None,
        }
    }

    pub(crate) fn set_expired(&mut self) {
        self.previous = HandshakeState::Expired;
        self.state = HandshakeState::Expired;
    }

    pub(crate) fn is_expired(&self) -> bool {
        matches!(self.state, HandshakeState::Expired)
    }

    pub(crate) fn has_cookie(&self) -> bool {
        self.cookies.write_cookie.is_some()
    }

    pub(crate) fn clear_cookie(&mut self) {
        self.cookies.write_cookie = None;
    }

    // The index used is 24 bits for peer index, allowing for 16M active peers per server and 8 bits for cyclic session index
    fn inc_index(&mut self) -> u32 {
        let index = self.next_index;
        let idx8 = index as u8;
        self.next_index = (index & !0xff) | u32::from(idx8.wrapping_add(1));
        self.next_index
    }

    pub(crate) fn set_static_private(
        &mut self,
        private_key: [u8; PRIVATE_KEY_LEN],
        public_key: PublicKey,
    ) -> Result<(), WireGuardError> {
        self.params.set_static_private(self.suite, private_key, public_key)
    }

    pub(super) fn receive_handshake_initialization<'a>(
        &mut self,
        packet: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        // initiator.chaining_key = HASH(CONSTRUCTION)
        let mut chaining_key = self.suite.initial_chain_key;
        // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
        let mut hash = self.suite.initial_hash;
        hash = self.suite.hash(&hash, &self.params.static_public);
        // msg.sender_index = little_endian(initiator.sender_index)
        let peer_index = packet.sender_idx;
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        let peer_ephemeral_public = PublicKey::from_slice(packet.unencrypted_ephemeral)?;
        // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
        hash = self.suite.hash(&hash, &peer_ephemeral_public);
        // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(
            &self.suite.hmac(&chaining_key, &peer_ephemeral_public),
            &[0x01],
        );
        // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
        let ephemeral_shared = (self.suite.dh().shared)(&self.params.static_private, &peer_ephemeral_public)?;
        let temp = self.suite.hmac(&chaining_key, &ephemeral_shared);
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = self.suite.hmac2(&temp, &chaining_key, &[0x02]);

        /* Sized by the maximum and used to the SUITE's length. Left at the
         * full 65, a 32 byte suite decrypted into the head of the buffer and
         * then compared a 32 byte key against 65 bytes, 33 of them zero, so
         * every handshake failed with WrongKey. */
        let mut decrypted = [0u8; MAX_PUBLIC_KEY_LEN];
        let peer_static_public_decrypted = &mut decrypted[..self.suite.public_key_len];
        // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
        self.suite.open(
            peer_static_public_decrypted,
            aead_key(self.suite, &key),
            0,
            packet.encrypted_static,
            &hash,
        )?;

        ring::constant_time::verify_slices_are_equal(
            &self.params.peer_static_public,
            peer_static_public_decrypted,
        )
        .map_err(|_| WireGuardError::WrongKey)?;

        // initiator.hash = HASH(initiator.hash || msg.encrypted_static)
        hash = self.suite.hash(&hash, packet.encrypted_static);
        // temp = HMAC(initiator.chaining_key, DH(initiator.static_private, responder.static_public))
        let temp = self.suite.hmac(&chaining_key, &self.params.static_shared);
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = self.suite.hmac2(&temp, &chaining_key, &[0x02]);
        // msg.encrypted_timestamp = AEAD(key, 0, TAI64N(), initiator.hash)
        let mut timestamp = [0u8; TIMESTAMP_LEN];
        self.suite.open(&mut timestamp, aead_key(self.suite, &key), 0, packet.encrypted_timestamp, &hash)?;

        let timestamp = Tai64N::parse(&timestamp)?;
        if !timestamp.after(&self.last_handshake_timestamp) {
            // Possibly a replay
            return Err(WireGuardError::WrongTai64nTimestamp);
        }
        self.last_handshake_timestamp = timestamp;

        // initiator.hash = HASH(initiator.hash || msg.encrypted_timestamp)
        hash = self.suite.hash(&hash, packet.encrypted_timestamp);

        self.previous = std::mem::replace(
            &mut self.state,
            HandshakeState::InitReceived {
                chaining_key,
                hash,
                peer_ephemeral_public,
                peer_index,
            },
        );

        self.format_handshake_response(dst)
    }

    pub(super) fn receive_handshake_response(
        &mut self,
        packet: HandshakeResponse,
    ) -> Result<Session, WireGuardError> {
        // Check if there is a handshake awaiting a response and return the correct one
        let (state, is_previous) = match (&self.state, &self.previous) {
            (HandshakeState::InitSent(s), _) if s.local_index == packet.receiver_idx => (s, false),
            (_, HandshakeState::InitSent(s)) if s.local_index == packet.receiver_idx => (s, true),
            _ => return Err(WireGuardError::UnexpectedPacket),
        };

        let peer_index = packet.sender_idx;
        let local_index = state.local_index;

        let unencrypted_ephemeral = PublicKey::from_slice(packet.unencrypted_ephemeral)?;
        // msg.unencrypted_ephemeral = DH_PUBKEY(responder.ephemeral_private)
        // responder.hash = HASH(responder.hash || msg.unencrypted_ephemeral)
        let mut hash = self.suite.hash(&state.hash, &unencrypted_ephemeral);
        // temp = HMAC(responder.chaining_key, msg.unencrypted_ephemeral)
        let temp = self.suite.hmac(&state.chaining_key, &unencrypted_ephemeral);
        // responder.chaining_key = HMAC(temp, 0x1)
        let mut chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.ephemeral_public))
        let ephemeral_shared = (self.suite.dh().shared)(&state.ephemeral_private, &unencrypted_ephemeral)?;
        let temp = self.suite.hmac(&chaining_key, &ephemeral_shared);
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.static_public))
        let temp = self.suite.hmac(
            &chaining_key,
            &(self.suite.dh().shared)(&self.params.static_private, &unencrypted_ephemeral)?
        );
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, preshared_key)
        let temp = self.suite.hmac(
            &chaining_key,
            &self.params.preshared_key.unwrap_or([0u8; 32])[..],
        );
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp2 = HMAC(temp, responder.chaining_key || 0x2)
        let temp2 = self.suite.hmac2(&temp, &chaining_key, &[0x02]);
        // key = HMAC(temp, temp2 || 0x3)
        let key = self.suite.hmac2(&temp, &temp2, &[0x03]);
        // responder.hash = HASH(responder.hash || temp2)
        hash = self.suite.hash(&hash, &temp2);
        // msg.encrypted_nothing = AEAD(key, 0, [empty], responder.hash)
        self.suite.open(&mut [], aead_key(self.suite, &key), 0, packet.encrypted_nothing, &hash)?;

        // responder.hash = HASH(responder.hash || msg.encrypted_nothing)
        // hash = self.suite.hash(hash, buf[ENC_NOTHING_OFF..ENC_NOTHING_OFF + ENC_NOTHING_SZ]);

        // Derive keys
        // temp1 = HMAC(initiator.chaining_key, [empty])
        // temp2 = HMAC(temp1, 0x1)
        // temp3 = HMAC(temp1, temp2 || 0x2)
        // initiator.sending_key = temp2
        // initiator.receiving_key = temp3
        // initiator.sending_key_counter = 0
        // initiator.receiving_key_counter = 0
        let temp1 = self.suite.hmac(&chaining_key, &[]);
        let temp2 = self.suite.hmac(&temp1, &[0x01]);
        let temp3 = self.suite.hmac2(&temp1, &temp2, &[0x02]);

        let rtt_time = Instant::now().duration_since(state.time_sent);
        self.last_rtt = Some(rtt_time.as_millis() as u32);

        if is_previous {
            self.previous = HandshakeState::None;
        } else {
            self.state = HandshakeState::None;
        }
        Ok(Session::new(self.suite, local_index, peer_index, &temp3, &temp2))
    }

    pub(super) fn receive_cookie_reply(
        &mut self,
        packet: PacketCookieReply,
    ) -> Result<(), WireGuardError> {
        let mac1 = match self.cookies.last_mac1 {
            Some(mac) => mac,
            None => {
                return Err(WireGuardError::UnexpectedPacket);
            }
        };

        let local_index = self.cookies.index;
        if packet.receiver_idx != local_index {
            return Err(WireGuardError::WrongIndex);
        }
        // msg.encrypted_cookie = AEAD(HASH(LABEL_COOKIE || responder.static_public), msg.nonce, cookie, last_received_msg.mac1)
        let key = self.suite.hash(LABEL_COOKIE, &self.params.peer_static_public); // TODO: pre-compute

        let aad = &mac1[..];

        /* The reply's own geometry comes from the suite: the nonce is the
         * COOKIE aead's length, which is 24 under stock and 16 here, and the
         * cookie is MAC-sized. The packet hands over the undivided tail
         * because its split is not knowable until the suite is, and a reply
         * framed for another suite is refused by this length check rather than
         * mis-sliced. */
        let (nonce, sealed) = packet
            .body
            .split_at_checked(self.suite.cookie_nonce_len)
            .ok_or(WireGuardError::InvalidPacket)?;
        if sealed.len() != self.suite.cookie_len() + self.suite.aead_overhead {
            return Err(WireGuardError::InvalidPacket);
        }

        let mut plaintext = [0u8; MAX_HASH_LEN];
        let cookie = &mut plaintext[..self.suite.cookie_len()];
        self.suite.open_cookie(cookie, &key, nonce, sealed, aad)?;

        self.cookies.write_cookie = Some(Digest::from_slice(cookie));
        Ok(())
    }

    // Compute and append mac1 and mac2 to a handshake message
    fn append_mac1_and_mac2<'a>(
        &mut self,
        local_index: u32,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        /* From the suite, not from two hardcoded MAC widths. Measured
         * backwards from the end of the message with constants, as this was
         * written, both offsets are wrong for any suite whose hash is not the
         * one the constants were chosen for, and wrong in the same way here as
         * in the verifier, so the two agree with each other and mac1 lands
         * across the mac1/mac2 boundary. */
        let mac1_off = self.suite.mac1_offset(dst.len());
        let mac2_off = self.suite.mac2_offset(dst.len());

        // msg.mac1 = MAC(HASH(LABEL_MAC1 || responder.static_public), msg[0:offsetof(msg.mac1)])
        let msg_mac1 = self.suite.mac(&self.params.sending_mac1_key, &dst[..mac1_off]);

        dst[mac1_off..mac2_off].copy_from_slice(&msg_mac1);

        //msg.mac2 = MAC(initiator.last_received_cookie, msg[0:offsetof(msg.mac2)])
        if let Some(cookie) = self.cookies.write_cookie {
            let msg_mac2 = self.suite.mac(&cookie, &dst[..mac2_off]);
            dst[mac2_off..].copy_from_slice(&msg_mac2);
        } else {
            /* No cookie has been issued, so the field is zeroed rather than
             * carrying a MAC. Its width is still the suite's. */
            for b in dst[mac2_off..].iter_mut() {
                *b = 0;
            }
        }

        self.cookies.index = local_index;
        self.cookies.last_mac1 = Some(msg_mac1);
        Ok(dst)
    }

    pub(super) fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let framed_len = self.suite.initiation_len();
        if dst.len() < framed_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        /* Every field width below comes from the suite. They were literals,
         * which is the same thing only for the one suite those literals were
         * written for. */
        let pk = self.suite.public_key_len;
        let tag = self.suite.aead_overhead;
        let (message_type, rest) = dst.split_at_mut(4);
        let (sender_index, rest) = rest.split_at_mut(4);
        let (unencrypted_ephemeral, rest) = rest.split_at_mut(pk);
        let (encrypted_static, rest) = rest.split_at_mut(pk + tag);
        let (encrypted_timestamp, _) = rest.split_at_mut(suite::TIMESTAMP_LEN + tag);

        let local_index = self.inc_index();

        // initiator.chaining_key = HASH(CONSTRUCTION)
        let mut chaining_key = self.suite.initial_chain_key;
        // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
        let mut hash = self.suite.initial_hash;
        hash = self.suite.hash(&hash, &self.params.peer_static_public);
        // initiator.ephemeral_private = DH_GENERATE()
        /* The EPHEMERAL key comes from the suite's key exchange too. Two
         * call sites here still generated a P-256 pair whatever the suite
         * was, which a 32 byte suite caught as a copy_from_slice panic:
         * source slice length 65 does not match destination 32. */
        let ephemeral_private = (self.suite.dh().generate)()?;
        // msg.message_type = 1
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&super::HANDSHAKE_INIT.to_le_bytes());
        // msg.sender_index = little_endian(initiator.sender_index)
        sender_index.copy_from_slice(&local_index.to_le_bytes());
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        unencrypted_ephemeral
            .copy_from_slice(&(self.suite.dh().public)(&ephemeral_private)?);
        // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
        hash = self.suite.hash(&hash, unencrypted_ephemeral);
        // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&self.suite.hmac(&chaining_key, unencrypted_ephemeral), &[0x01]);
        // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
        let ephemeral_shared = (self.suite.dh().shared)(&ephemeral_private, &self.params.peer_static_public)?;
        let temp = self.suite.hmac(&chaining_key, &ephemeral_shared);
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = self.suite.hmac2(&temp, &chaining_key, &[0x02]);
        // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
        self.suite.seal(
            encrypted_static,
            aead_key(self.suite, &key),
            0,
            &self.params.static_public,
            &hash,
        );
        // initiator.hash = HASH(initiator.hash || msg.encrypted_static)
        hash = self.suite.hash(&hash, encrypted_static);
        // temp = HMAC(initiator.chaining_key, DH(initiator.static_private, responder.static_public))
        let temp = self.suite.hmac(&chaining_key, &self.params.static_shared);
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = self.suite.hmac2(&temp, &chaining_key, &[0x02]);
        // msg.encrypted_timestamp = AEAD(key, 0, TAI64N(), initiator.hash)
        let timestamp = self.stamper.stamp();
        self.suite.seal(encrypted_timestamp, aead_key(self.suite, &key), 0, &timestamp, &hash);
        // initiator.hash = HASH(initiator.hash || msg.encrypted_timestamp)
        hash = self.suite.hash(&hash, encrypted_timestamp);

        let time_now = Instant::now();
        self.previous = std::mem::replace(
            &mut self.state,
            HandshakeState::InitSent(HandshakeInitSentState {
                local_index,
                chaining_key,
                hash,
                ephemeral_private,
                time_sent: time_now,
            }),
        );

        self.append_mac1_and_mac2(local_index, &mut dst[..framed_len])?;

        /* The name goes on after the MACs, because it sits outside both of them
         * and needs no MAC: altering it in flight changes the initial chaining
         * key, so every key derived afterwards is wrong and the handshake fails
         * to authenticate. The two frozen constructions send none and stay
         * byte-identical to what deploys today. */
        if !self.suite.carries_wire_name() {
            return Ok(&mut dst[..framed_len]);
        }
        let name = self.suite.name();
        let wire_len = framed_len + name.len() + 1;
        if dst.len() < wire_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        dst[framed_len..framed_len + name.len()].copy_from_slice(name);
        dst[wire_len - 1] = name.len() as u8;
        Ok(&mut dst[..wire_len])
    }

    fn format_handshake_response<'a>(
        &mut self,
        dst: &'a mut [u8],
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        let framed_len = self.suite.response_len();
        if dst.len() < framed_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let state = std::mem::replace(&mut self.state, HandshakeState::None);
        let (mut chaining_key, mut hash, peer_ephemeral_public, peer_index) = match state {
            HandshakeState::InitReceived {
                chaining_key,
                hash,
                peer_ephemeral_public,
                peer_index,
            } => (chaining_key, hash, peer_ephemeral_public, peer_index),
            _ => {
                panic!("Unexpected attempt to call send_handshake_response");
            }
        };

        let pk = self.suite.public_key_len;
        let tag = self.suite.aead_overhead;
        let (message_type, rest) = dst.split_at_mut(4);
        let (sender_index, rest) = rest.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (unencrypted_ephemeral, rest) = rest.split_at_mut(pk);
        let (encrypted_nothing, _) = rest.split_at_mut(tag);

        // responder.ephemeral_private = DH_GENERATE()
        /* The EPHEMERAL key comes from the suite's key exchange too. Two
         * call sites here still generated a P-256 pair whatever the suite
         * was, which a 32 byte suite caught as a copy_from_slice panic:
         * source slice length 65 does not match destination 32. */
        let ephemeral_private = (self.suite.dh().generate)()?;
        let local_index = self.inc_index();
        // msg.message_type = 2
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&super::HANDSHAKE_RESP.to_le_bytes());
        // msg.sender_index = little_endian(responder.sender_index)
        sender_index.copy_from_slice(&local_index.to_le_bytes());
        // msg.receiver_index = little_endian(initiator.sender_index)
        receiver_index.copy_from_slice(&peer_index.to_le_bytes());
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        unencrypted_ephemeral
            .copy_from_slice(&(self.suite.dh().public)(&ephemeral_private)?);
        // responder.hash = HASH(responder.hash || msg.unencrypted_ephemeral)
        hash = self.suite.hash(&hash, unencrypted_ephemeral);
        // temp = HMAC(responder.chaining_key, msg.unencrypted_ephemeral)
        let temp = self.suite.hmac(&chaining_key, unencrypted_ephemeral);
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.ephemeral_public))
        let ephemeral_shared = (self.suite.dh().shared)(&ephemeral_private, &peer_ephemeral_public)?;
        let temp = self.suite.hmac(&chaining_key, &ephemeral_shared);
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.static_public))
        let temp = self.suite.hmac(
            &chaining_key,
            &(self.suite.dh().shared)(&ephemeral_private, &self.params.peer_static_public)?
        );
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp = HMAC(responder.chaining_key, preshared_key)
        let temp = self.suite.hmac(
            &chaining_key,
            &self.params.preshared_key.unwrap_or([0u8; 32])[..],
        );
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = self.suite.hmac(&temp, &[0x01]);
        // temp2 = HMAC(temp, responder.chaining_key || 0x2)
        let temp2 = self.suite.hmac2(&temp, &chaining_key, &[0x02]);
        // key = HMAC(temp, temp2 || 0x3)
        let key = self.suite.hmac2(&temp, &temp2, &[0x03]);
        // responder.hash = HASH(responder.hash || temp2)
        hash = self.suite.hash(&hash, &temp2);
        // msg.encrypted_nothing = AEAD(key, 0, [empty], responder.hash)
        self.suite.seal(encrypted_nothing, aead_key(self.suite, &key), 0, &[], &hash);

        // Derive keys
        // temp1 = HMAC(initiator.chaining_key, [empty])
        // temp2 = HMAC(temp1, 0x1)
        // temp3 = HMAC(temp1, temp2 || 0x2)
        // initiator.sending_key = temp2
        // initiator.receiving_key = temp3
        // initiator.sending_key_counter = 0
        // initiator.receiving_key_counter = 0
        let temp1 = self.suite.hmac(&chaining_key, &[]);
        let temp2 = self.suite.hmac(&temp1, &[0x01]);
        let temp3 = self.suite.hmac2(&temp1, &temp2, &[0x02]);

        let dst = self.append_mac1_and_mac2(local_index, &mut dst[..framed_len])?;

        Ok((dst, Session::new(self.suite, local_index, peer_index, &temp2, &temp3)))
    }
}

